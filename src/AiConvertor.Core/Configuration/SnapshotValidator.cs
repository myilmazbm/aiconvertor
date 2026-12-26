using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text.Json;
using AiConvertor.Core.Errors;
using AiConvertor.Core.Net;
using AiConvertor.Core.Patterns;
using AiConvertor.Core.Security;

namespace AiConvertor.Core.Configuration;

/// <summary>
/// Okunmuş bir snapshot'ın anlamsal kurallarını denetler (FR-1, FR-2, MR-4, MR-12). Kurallar, kodlar ve hata yolları
/// docs/snapshot-bicimi.md "Doğrulama kuralları" bölümündedir.
/// </summary>
public static partial class SnapshotValidator
{
    private const int MaxNameLength = 200;
    private const int MaxCidrListCount = 256;
    private const int MaxPathLength = 2048;
    private const int MaxRegexPathLength = 1024;
    private const int MinTimeoutSeconds = 1;
    private const int MaxTimeoutSeconds = 300;
    private const int MaxTargetCount = 64;
    private const int MinWeight = 1;
    private const int MaxWeight = 1000;
    private const int MaxForwardedHostCount = 64;
    private const int MaxVariableCount = ConfigNames.MaxVariableCount;
    private const int MaxVariableValueLength = ConfigNames.MaxVariableValueLength;
    private const int MaxGlobalPolicyCount = 256;
    private const int MaxLevelPolicyCount = 32;
    private const int MaxErrorTemplateCount = 64;
    private const int MaxTemplateBodyLength = 8192;
    private const int MaxPort = 65535;
    private const int MaxDescriptionLength = 1000;
    private const int MaxCategoryCount = 16;
    private const int MaxCategoryLength = 64;

    // Hata mesajları sabittir ve alan değerini içermez: URL'deki parola ya da desen loga sızmasın.
    private const string IdentifierMessage = "Value must be 1-64 characters of a-z, 0-9 or '-'.";
    private const string TimeoutMessage = "Timeout must be between 1 and 300 seconds.";
    private const string LevelListMessage = "List must have at most 32 entries.";
    private const string DuplicatePolicyMessage = "Policy id is already used in the same scope.";
    private const string ReservedPathMessage = "Paths under /.aiconvertor are reserved for worker identity endpoints.";

    private static readonly SearchValues<char> HostNameChars =
        SearchValues.Create("-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");

    private static readonly SearchValues<char> IPv4Chars = SearchValues.Create(".0123456789");

    private static readonly SearchValues<char> CategoryChars = SearchValues.Create("-0123456789abcdefghijklmnopqrstuvwxyz");

    /// <summary>
    /// Rota desenlerinin süreç geneli geçerlilik önbelleği (9cM-2): <see cref="ValidateUncachedPattern"/>'ın iki
    /// derleme adımını varsayılan sınırlarla saklar. Yalnız bu doğrulayıcının rota desenleri içindir; başka regex alanı
    /// onu kullanmaz. Set erişimcisi yoktur: örnek başka doğrulayıcılı bir örnekle değiştirilemez.
    /// </summary>
    internal static PatternValidityCache RoutePatternValidity { get; } = new(ValidateUncachedPattern,
        PatternValidityCache.DefaultMaxCostBytes, PatternValidityCache.DefaultMaxEntries);

    /// <summary>
    /// Snapshot'ın tüm kurallarını uygular ve tüm hataları belge sırasıyla döndürür; ilk hatada durmaz. Boş liste
    /// snapshot'ın geçerli olduğu anlamına gelir. Her alan en fazla bir hata üretir.
    /// </summary>
    public static IReadOnlyList<ConfigError> Validate(ConfigSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var errors = new List<ConfigError>();
        if (snapshot.Revision < 1)
        {
            Add(errors, "$.revision", ConfigErrorCodes.OutOfRange, "Revision must be at least 1.");
        }

        var (truststores, keystores) = ValidateEnvironment(snapshot.Environment, errors);
        ValidateVariables(snapshot.Variables, errors);

        // Yineleme denetimleri yalnız biçim kuralından geçmiş değerleri kaydeder; bozuk değer ikinci bir hata üretmez.
        ValidatePolicies(snapshot.Policies, "$.policies", MaxGlobalPolicyCount,
            "List must have at most 256 entries.", new HashSet<string>(StringComparer.Ordinal), truststores, errors);
        ValidateErrorTemplates(snapshot.ErrorTemplates, "$.error_templates", errors);

        // Varlık denetimi tüm tanımlara bakar: sayı ya da biçim hatalı kök liste, başvurularda ikinci hata üretmez.
        var globalPolicyIds = snapshot.Policies.Select(p => p.Id).ToHashSet(StringComparer.Ordinal);
        var ids = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < snapshot.Proxies.Count; i++)
        {
            ValidateProxy(snapshot.Proxies[i], Item("$.proxies", i), snapshot.Environment.ProtocolFamily, ids,
                globalPolicyIds, truststores, keystores, errors);
        }

        return errors;
    }

    // Dönen değer truststore ve keystore başvurularının kurallarının girdisidir (bkz. ValidateTls).
    private static TlsNames ValidateEnvironment(EnvironmentDefinition environment, List<ConfigError> errors)
    {
        if (!IsIdentifier(environment.Name))
        {
            Add(errors, "$.environment.name", ConfigErrorCodes.InvalidValue, IdentifierMessage);
        }

        ValidateCidrList(environment.TrustedProxies, "$.environment.trusted_proxies", rejectAllAddresses: true, errors);
        ValidateForwardedHosts(environment.TrustedForwardedHosts, "$.environment.trusted_forwarded_hosts", errors);
        ValidateCidrList(environment.Outbound.Allow, "$.environment.outbound.allow", rejectAllAddresses: false, errors);
        ValidateCidrList(environment.Outbound.Deny, "$.environment.outbound.deny", rejectAllAddresses: false, errors);
        return ValidateTls(environment.Tls, errors);
    }

    private static void ValidateForwardedHosts(IReadOnlyList<string> hosts, string path, List<ConfigError> errors)
    {
        if (hosts.Count > MaxForwardedHostCount)
        {
            Add(errors, path, ConfigErrorCodes.OutOfRange, "List must have at most 64 entries.");
            return;
        }

        for (var k = 0; k < hosts.Count; k++)
        {
            if (!IsHostAndPort(hosts[k]))
            {
                Add(errors, Item(path, k), ConfigErrorCodes.InvalidValue,
                    "Entry must be a DNS name, an IPv4 address or a bracketed IPv6 address, optionally followed by " +
                    "':' and a port between 1 and 65535.");
            }
        }
    }

    private static void ValidateVariables(IReadOnlyDictionary<string, string> variables, List<ConfigError> errors)
    {
        const string Path = "$.variables";
        if (variables.Count > MaxVariableCount)
        {
            Add(errors, Path, ConfigErrorCodes.OutOfRange, "Variables must have at most 256 entries.");
            return;
        }

        // Sözlüğün kendi hatası öğe hatalarından önce gelir (belge sırası). Hatalı ad yola girmez: ad satır sonu ya da
        // yol ayracı taşıyabilir.
        foreach (var name in variables.Keys)
        {
            if (!IsVariableName(name))
            {
                Add(errors, Path, ConfigErrorCodes.InvalidVariable,
                    "Variable names must be 1-64 characters of A-Z, 0-9 or '_' and must not start with a digit.");
                break;
            }
        }

        foreach (var (name, value) in variables)
        {
            if (IsVariableName(name) && value.Length > MaxVariableValueLength)
            {
                Add(errors, Path + "." + name, ConfigErrorCodes.OutOfRange,
                    "Variable value must be at most 8192 characters.");
            }
        }
    }

    // Kök listede kimlik kümesi yalnız kök listeye, proxy ve endpoint listelerinde proxy kapsamına aittir.
    private static void ValidatePolicies(
        IReadOnlyList<PolicyDefinition> policies,
        string path,
        int maxCount,
        string countMessage,
        HashSet<string> scopeIds,
        TruststoreNames truststores,
        List<ConfigError> errors)
    {
        if (policies.Count > maxCount)
        {
            Add(errors, path, ConfigErrorCodes.OutOfRange, countMessage);
            return;
        }

        for (var j = 0; j < policies.Count; j++)
        {
            var policy = policies[j];
            var itemPath = Item(path, j);
            if (!IsIdentifier(policy.Id))
            {
                Add(errors, itemPath + ".id", ConfigErrorCodes.InvalidValue, IdentifierMessage);
            }
            else if (!scopeIds.Add(policy.Id))
            {
                Add(errors, itemPath + ".id", ConfigErrorCodes.DuplicatePolicyId, DuplicatePolicyMessage);
            }

            if (!IsIdentifier(policy.Type))
            {
                Add(errors, itemPath + ".type", ConfigErrorCodes.InvalidValue, IdentifierMessage);
            }

            if (policy.Config.ValueKind != JsonValueKind.Object)
            {
                Add(errors, itemPath + ".config", ConfigErrorCodes.InvalidPolicyConfig,
                    "Policy config must be a JSON object.");
            }
            else
            {
                ValidatePolicyTruststore(policy.Config, itemPath + ".config", truststores, errors);
            }

            RejectUnsupported(policy.Condition is not null, itemPath + ".condition", errors);
        }
    }

    // Bir seviyenin (proxy ya da endpoint) listeleri: önce yerel politikalar, sonra global başvurular.
    private static void ValidatePolicyLevel(
        IReadOnlyList<PolicyDefinition> policies,
        IReadOnlyList<string> globalPolicies,
        string path,
        HashSet<string> globalPolicyIds,
        HashSet<string> scopeIds,
        TruststoreNames truststores,
        List<ConfigError> errors)
    {
        ValidatePolicies(policies, path + ".policies", MaxLevelPolicyCount, LevelListMessage, scopeIds, truststores,
            errors);

        var listPath = path + ".global_policies";
        if (globalPolicies.Count > MaxLevelPolicyCount)
        {
            Add(errors, listPath, ConfigErrorCodes.OutOfRange, LevelListMessage);
            return;
        }

        for (var m = 0; m < globalPolicies.Count; m++)
        {
            var id = globalPolicies[m];
            if (!IsIdentifier(id))
            {
                Add(errors, Item(listPath, m), ConfigErrorCodes.InvalidValue, IdentifierMessage);
            }
            else if (!globalPolicyIds.Contains(id))
            {
                Add(errors, Item(listPath, m), ConfigErrorCodes.UnknownGlobalPolicy,
                    "Reference must name a policy defined in the root policies list.");
            }
            else if (!scopeIds.Add(id))
            {
                Add(errors, Item(listPath, m), ConfigErrorCodes.DuplicatePolicyId, DuplicatePolicyMessage);
            }
        }
    }

    // rejectAllAddresses: /0 önekli güvenilir proxy aralığı her peer'e istemci IP'sini yazdırırdı (2G-5). Deny
    // listesinde /0 anlamlıdır (ör. ::/0 tüm IPv6'yı engeller).
    private static void ValidateCidrList(
        IReadOnlyList<string> list, string path, bool rejectAllAddresses, List<ConfigError> errors)
    {
        if (list.Count > MaxCidrListCount)
        {
            Add(errors, path, ConfigErrorCodes.OutOfRange, "List must have at most 256 entries.");
            return;
        }

        for (var k = 0; k < list.Count; k++)
        {
            if (!CidrParser.TryParse(list[k], out var network))
            {
                Add(errors, Item(path, k), ConfigErrorCodes.InvalidCidr, "Entry must be an IP address or a CIDR range.");
            }
            else if (rejectAllAddresses && network.PrefixLength == 0)
            {
                Add(errors, Item(path, k), ConfigErrorCodes.InvalidValue,
                    "Trusted proxy entries must not cover all addresses.");
            }
        }
    }

    private static void ValidateProxy(
        ApiProxy proxy,
        string path,
        ProtocolFamily protocolFamily,
        HashSet<string> ids,
        HashSet<string> globalPolicyIds,
        TruststoreNames truststores,
        KeystoreNames keystores,
        List<ConfigError> errors)
    {
        if (!IsIdentifier(proxy.Id))
        {
            Add(errors, path + ".id", ConfigErrorCodes.InvalidValue, IdentifierMessage);
        }
        else if (!ids.Add(proxy.Id))
        {
            Add(errors, path + ".id", ConfigErrorCodes.DuplicateId, "Proxy id is already used by an earlier proxy.");
        }

        if (proxy.Name.Length is < 1 or > MaxNameLength)
        {
            Add(errors, path + ".name", ConfigErrorCodes.InvalidValue, "Proxy name must be 1-200 characters.");
        }

        ValidateMetadata(proxy.Metadata, path + ".metadata", errors);

        if (!IsSupported(proxy.Type, protocolFamily))
        {
            Add(errors, path + ".type", ConfigErrorCodes.IncompatibleProxyType,
                "Proxy type is not supported by the environment's protocol family.");
        }

        if (!IsValidBasePath(proxy.BasePath))
        {
            Add(errors, path + ".base_path", ConfigErrorCodes.InvalidPath,
                "Base path must start with '/', must not end with '/' unless it is the root and must not contain " +
                "'*', '?', '#', '//', whitespace or control characters.");
        }
        else if (ReservedPaths.IsReserved(proxy.BasePath))
        {
            Add(errors, path + ".base_path", ConfigErrorCodes.ReservedPath, ReservedPathMessage);
        }

        ValidateClientRoute(proxy.ClientRoute, proxy.BasePath, path + ".client_route", errors);

        if (!IsTimeout(proxy.TimeoutSeconds))
        {
            Add(errors, path + ".timeout_seconds", ConfigErrorCodes.OutOfRange, TimeoutMessage);
        }

        ValidateRange(proxy.DeadlineSeconds, MinDeadlineSeconds, MaxDeadlineSeconds, path + ".deadline_seconds",
            "Deadline must be between 1 and 300 seconds.", errors);

        if (proxy.Endpoints.Count == 0)
        {
            Add(errors, path + ".endpoints", ConfigErrorCodes.OutOfRange, "Proxy must have at least one endpoint.");
        }

        // Politika kimlikleri proxy kapsamında benzersizdir: aynı politika aynı istekte iki kez uygulanmaz.
        var policyIds = new HashSet<string>(StringComparer.Ordinal);
        var rootBasePath = EndpointRoute.BasePaths(proxy).Contains("/", StringComparer.Ordinal);
        for (var j = 0; j < proxy.Endpoints.Count; j++)
        {
            var endpoint = proxy.Endpoints[j];
            var endpointPath = Item(path + ".endpoints", j);
            ValidateEndpoint(endpoint, endpointPath, rootBasePath, errors);
            ValidatePolicyLevel(endpoint.Policies, endpoint.GlobalPolicies, endpointPath, globalPolicyIds, policyIds,
                truststores, errors);
            RejectUnsupported(endpoint.Soap is not null, endpointPath + ".soap", errors);
        }

        ValidateTargets(proxy.Upstream.Targets, path + ".upstream.targets", errors);
        ValidateUpstreamResilience(proxy.Upstream, path + ".upstream", errors);
        ValidateRetry(proxy.Upstream.Retry, path + ".upstream.retry", errors);
        ValidateConnection(proxy.Upstream, path + ".upstream", errors);
        ValidateUpstreamTruststore(proxy.Upstream, path + ".upstream", truststores.Defined, errors);
        ValidateIdentityAndRedirects(proxy.Upstream, path + ".upstream", keystores, errors);
        RejectUnsupportedUpstreamFields(proxy.Upstream, path + ".upstream", errors);
        ValidatePolicyLevel(proxy.Policies, proxy.GlobalPolicies, path, globalPolicyIds, policyIds, truststores, errors);
        RejectUnsupported(proxy.DisabledPolicies is not null, path + ".disabled_policies", errors);
        ValidateErrorTemplates(proxy.ErrorTemplates, path + ".error_templates", errors);
        ValidateErrorHandling(proxy.ErrorHandling, path + ".error_handling", errors);
        ValidateProxyKey(proxy.ProxyKey, path + ".proxy_key", errors);
    }

    // FR-1.4. Uzunluk UTF-16 kod birimidir (string.Length): sınır kodlamadan bağımsız ve ucuzdur. Açıklama serbest metindir;
    // '\n' dışındaki denetim karakteri ve eşi olmayan vekil, gösterimde ve logda metni bozacağı için reddedilir. "${" düz
    // metindir. Kategori portal araması için düz bir ad kümesidir; yineleme hatası sonraki öğeye verilir.
    private static void ValidateMetadata(ProxyMetadata? metadata, string path, List<ConfigError> errors)
    {
        if (metadata is null)
        {
            return;
        }

        if (metadata.Description is { } description)
        {
            if (description.Length is < 1 or > MaxDescriptionLength)
            {
                Add(errors, path + ".description", ConfigErrorCodes.OutOfRange,
                    "Description must be 1-1000 UTF-16 code units.");
            }
            else if (!IsDescriptionText(description))
            {
                Add(errors, path + ".description", ConfigErrorCodes.InvalidValue,
                    "Description must not contain unpaired surrogates or control characters other than line feed.");
            }
        }

        var listPath = path + ".categories";
        var categories = metadata.Categories;
        if (categories.Count > MaxCategoryCount)
        {
            Add(errors, listPath, ConfigErrorCodes.OutOfRange, "Categories must have at most 16 entries.");
            return;
        }

        HashSet<string>? seen = null;
        for (var k = 0; k < categories.Count; k++)
        {
            var category = categories[k];
            if (!IsCategory(category))
            {
                Add(errors, Item(listPath, k), ConfigErrorCodes.InvalidValue,
                    "Category must be 1-64 characters of a-z, 0-9 or '-' and must start and end with a letter or digit.");
            }
            else if (!(seen ??= new HashSet<string>(StringComparer.Ordinal)).Add(category))
            {
                Add(errors, Item(listPath, k), ConfigErrorCodes.InvalidValue, "Category must not repeat.");
            }
        }
    }

    private static bool IsDescriptionText(string text)
    {
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (char.IsHighSurrogate(c) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                i++;
            }
            else if (char.IsSurrogate(c) || (char.IsControl(c) && c != '\n'))
            {
                return false;
            }
        }

        return true;
    }

    // ^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$; regex kullanılmaz.
    private static bool IsCategory(string? value) =>
        value is { Length: >= 1 and <= MaxCategoryLength }
        && !value.AsSpan().ContainsAnyExcept(CategoryChars)
        && value[0] != '-'
        && value[^1] != '-';

    // K-034 (a). Alan değişken kabul etmez ve çözülmez: "${" iki biçimin karakter kümesinin dışındadır ve biçim kuralı onu
    // reddeder. Mesajlar değeri taşımaz; özet loga girmez.
    private static void ValidateProxyKey(ProxyKeySettings? proxyKey, string path, List<ConfigError> errors)
    {
        if (proxyKey is null)
        {
            return;
        }

        if (!CredentialFormats.IsProxyKeyClientId(proxyKey.ClientId))
        {
            Add(errors, path + ".client_id", ConfigErrorCodes.InvalidValue, "client_id must be '"
                + CredentialFormats.ProxyKeyClientIdPrefix + "' followed by 32 lowercase hexadecimal characters.");
        }

        if (!CredentialFormats.IsHashFormat(proxyKey.SecretHash))
        {
            Add(errors, path + ".secret_hash", ConfigErrorCodes.InvalidValue,
                "secret_hash must be 's1:' followed by 43 base64url characters.");
        }
    }

    // Kurallar docs/hata-kodlari.md "Hata şablonları"ndadır. Geçersiz anahtarlı girdilerin içi denetlenmez.
    private static void ValidateErrorTemplates(
        IReadOnlyDictionary<string, ErrorTemplate> templates, string path, List<ConfigError> errors)
    {
        if (templates.Count > MaxErrorTemplateCount)
        {
            Add(errors, path, ConfigErrorCodes.OutOfRange, "Error templates must have at most 64 entries.");
            return;
        }

        // Hatalı anahtar sayısından bağımsız tek hata; hatalı anahtar yola ve mesaja girmez.
        if (templates.Keys.Any(key => !IsAllowedTemplateKey(key)))
        {
            Add(errors, path, ConfigErrorCodes.InvalidValue,
                "Error template keys must be 'default', a gateway error code that can be templated or a plugin code " +
                "ERR-9 followed by two digits.");
        }

        foreach (var (key, template) in templates)
        {
            if (!IsAllowedTemplateKey(key))
            {
                continue;
            }

            var itemPath = path + "." + key;
            var contentTypeAllowed = CompiledErrorTemplate.EncodingOf(template.ContentType) is not null;
            if (!contentTypeAllowed)
            {
                Add(errors, itemPath + ".content_type", ConfigErrorCodes.InvalidValue,
                    "Content type must be one of the allowed error template content types, without parameters.");
            }

            if (template.Body.Length is < 1 or > MaxTemplateBodyLength)
            {
                Add(errors, itemPath + ".body", ConfigErrorCodes.OutOfRange, "Template body must be 1-8192 characters.");
            }
            else if (contentTypeAllowed
                && !CompiledErrorTemplate.TryParse(template.Body, template.ContentType, out _, out var message))
            {
                Add(errors, itemPath + ".body", ConfigErrorCodes.InvalidTemplate, message);
            }
        }
    }

    // default, eklenti kodu (ERR-9 ve iki rakam) ya da katalogdaki bir kod. ERR-501 hariçtir: o yanıt snapshot
    // yokken üretilir ve şablonsuzdur.
    private static bool IsAllowedTemplateKey(string key) =>
        IsTemplateKey(key)
        && (key[0] == 'd'
            || key[4] == '9'
            || GatewayErrors.All.Any(d =>
                d != GatewayErrors.NotReady && string.Equals(d.Code, key, StringComparison.Ordinal)));

    // rootBasePath: yalnız kök taban yolunda endpoint yolu istek yolunun kendisidir; başka taban yolunun altındaki yol
    // ayrılmış önekle başlayamaz.
    private static void ValidateEndpoint(ApiEndpoint endpoint, string path, bool rootBasePath, List<ConfigError> errors)
    {
        if (endpoint.Match == PathMatchType.Regex)
        {
            // MR-4: düzenli ifade alanı değişken kabul etmez. Çözülmeyen başvuru hiçbir isteği eşleştirmeyen ölü bir
            // rota üretirdi. Bu yüzden denetim desen derlemesinden önce yapılır.
            if (endpoint.Path.Contains("${", StringComparison.Ordinal))
            {
                Add(errors, path + ".path", ConfigErrorCodes.InvalidVariable,
                    "Variables are not allowed in regular expression fields.");
            }
            else if (!IsValidPattern(endpoint.Path, out var message))
            {
                Add(errors, path + ".path", ConfigErrorCodes.InvalidRegex, message);
            }
        }
        else if (endpoint.Match == PathMatchType.Exact && !EndpointRoute.IsValidExactPath(endpoint.Path))
        {
            Add(errors, path + ".path", ConfigErrorCodes.InvalidPath,
                "Exact endpoint path must start with '/' and must not contain '*', '?', '#', '//', whitespace or " +
                "control characters.");
        }
        else if (!IsValidEndpointPath(endpoint.Path))
        {
            Add(errors, path + ".path", ConfigErrorCodes.InvalidPath,
                "Endpoint path must start with '/', may contain '*' only as its last character and must not " +
                "contain '?', '#', '//', whitespace or control characters.");
        }
        else if (rootBasePath && ReservedPaths.IsReserved(endpoint.Path))
        {
            // "/" ve "/*" gibi önekin altında olmayan ama onu kapsayan endpoint'ler ve regex endpoint'leri reddedilmez:
            // içe aktarılan kök taban yollu proxy'ler kırılırdı. Onları Gateway'in rota tablosu öncesi kuralı karşılar.
            Add(errors, path + ".path", ConfigErrorCodes.ReservedPath, ReservedPathMessage);
        }

        if (endpoint.TimeoutSeconds is { } timeout && !IsTimeout(timeout))
        {
            Add(errors, path + ".timeout_seconds", ConfigErrorCodes.OutOfRange, TimeoutMessage);
        }

        var seen = 0;
        for (var k = 0; k < endpoint.Methods.Count; k++)
        {
            var bit = MethodBit(endpoint.Methods[k]);
            if (bit == 0 || (seen & bit) != 0)
            {
                Add(errors, Item(path + ".methods", k), ConfigErrorCodes.InvalidMethod,
                    "Method must be one of GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS, TRACE in upper case and " +
                    "must not repeat.");
            }

            seen |= bit;
        }
    }

    private static bool IsValidTargetCount(IReadOnlyList<Target> targets) => targets.Count is >= 1 and <= MaxTargetCount;

    private static void ValidateTargets(IReadOnlyList<Target> targets, string path, List<ConfigError> errors)
    {
        // Sayı hatasında öğeler denetlenmez ve no_primary_target üretilmez: alan başına tek hata.
        if (!IsValidTargetCount(targets))
        {
            Add(errors, path, ConfigErrorCodes.OutOfRange, "Upstream must have 1-64 targets.");
            return;
        }

        if (!HasPrimary(targets))
        {
            Add(errors, path, ConfigErrorCodes.NoPrimaryTarget, "Upstream must have at least one primary target.");
        }

        for (var k = 0; k < targets.Count; k++)
        {
            var target = targets[k];
            var targetPath = Item(path, k);
            if (!IsValidUrl(target.Url))
            {
                Add(errors, targetPath + ".url", ConfigErrorCodes.InvalidUrl,
                    "Target URL must be an absolute http or https URL without user info, query or fragment.");
            }

            if (target.Weight is < MinWeight or > MaxWeight)
            {
                Add(errors, targetPath + ".weight", ConfigErrorCodes.OutOfRange, "Weight must be between 1 and 1000.");
            }

            // canary ve mirror FR-3 ile 1.x'te etkinleşir; tanımsız değerler de reddedilir (fail-closed).
            if (target.Type is not (TargetType.Primary or TargetType.FailoverOnly))
            {
                Add(errors, targetPath + ".type", ConfigErrorCodes.UnsupportedTargetType,
                    "Target type is not supported in this version.");
            }
        }
    }

    private static bool HasPrimary(IReadOnlyList<Target> targets)
    {
        for (var k = 0; k < targets.Count; k++)
        {
            if (targets[k].Type == TargetType.Primary)
            {
                return true;
            }
        }

        return false;
    }

    // MR-4: rest proxy'si http ve http_ws dinleyicilerinde çalışır; grpc dinleyicisi rest taşımaz.
    private static bool IsSupported(ProxyType type, ProtocolFamily protocolFamily) => type switch
    {
        ProxyType.Rest => protocolFamily is ProtocolFamily.Http or ProtocolFamily.HttpWs,
        _ => false,
    };

    private static bool IsIdentifier(string value) => ConfigNames.IsIdentifier(value);

    /// <summary>Değişken adı kuralı: <see cref="ConfigNames.IsVariableName"/>.</summary>
    internal static bool IsVariableName(string name) => ConfigNames.IsVariableName(name);

    /// <summary>
    /// Şablon anahtarının biçimi (yol segmenti kuralı): <c>default</c> ya da <c>ERR-</c> ve 3 ASCII rakam, ordinal.
    /// Doğrulamadaki izinli anahtar kuralı daha dardır.
    /// </summary>
    internal static bool IsTemplateKey(string key) =>
        string.Equals(key, "default", StringComparison.Ordinal)
        || (key.Length == 7
            && key.StartsWith("ERR-", StringComparison.Ordinal)
            && !key.AsSpan(4).ContainsAnyExceptInRange('0', '9'));

    // host ya da host:port. Regex kullanılmaz; IPv4 ve IPv6, CIDR listeleriyle aynı katı ayrıştırıcıdan geçer.
    private static bool IsHostAndPort(string value)
    {
        var span = value.AsSpan();
        if (span.StartsWith('['))
        {
            // Köşeli parantez içindeki ':' adresin parçasıdır; port ayracı ']' sonrasında aranır.
            var close = span.IndexOf(']');
            if (close < 0)
            {
                return false;
            }

            var address = span[1..close];
            var rest = span[(close + 1)..];
            return address.Contains(':')
                && !address.Contains('/')
                && CidrParser.TryParse(address.ToString(), out _)
                && (rest.IsEmpty || (rest[0] == ':' && IsPort(rest[1..])));
        }

        var colon = span.IndexOf(':');
        return colon < 0 ? IsHostName(span) : IsHostName(span[..colon]) && IsPort(span[(colon + 1)..]);
    }

    private static bool IsHostName(ReadOnlySpan<char> host)
    {
        if (host.IsEmpty)
        {
            return false;
        }

        // Yalnız rakam ve noktadan oluşan ad DNS adı sayılmaz: "10.0.0" ya da "999.0.0.1" IPv4 gibi okunur.
        if (!host.ContainsAnyExcept(IPv4Chars))
        {
            return CidrParser.TryParse(host.ToString(), out _);
        }

        if (host.ContainsAnyExcept(HostNameChars))
        {
            return false;
        }

        foreach (var label in host.Split('.'))
        {
            if (host[label].IsEmpty)
            {
                return false;
            }
        }

        return Uri.CheckHostName(host.ToString()) == UriHostNameType.Dns;
    }

    // 1-65535, yalnız rakam ve baştaki sıfır olmadan.
    private static bool IsPort(ReadOnlySpan<char> port) =>
        port.Length is >= 1 and <= 5
        && port[0] != '0'
        && int.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out var value)
        && value <= MaxPort;

    private static bool IsTimeout(int seconds) => seconds is >= MinTimeoutSeconds and <= MaxTimeoutSeconds;

    private static bool IsValidBasePath(string path) =>
        IsPathLike(path) && !path.AsSpan().Contains('*') && (path.Length == 1 || path[^1] != '/');

    private static bool IsValidEndpointPath(string path)
    {
        if (!IsPathLike(path))
        {
            return false;
        }

        // '*' yalnız sonda olabilir ve önek eşleşmesi anlamına gelir (FR-1.3).
        var star = path.AsSpan().IndexOf('*');
        return star < 0 || star == path.Length - 1;
    }

    /// <summary>Taban yolunun, path ve exact endpoint'lerinin ortak yol kuralları.</summary>
    /// <remarks>
    /// İstek yolu Kestrel'de çözülmüş olarak karşılaştırılır; sorgu, fragment, boş segment, boşluk ve kontrol karakteri
    /// taşıyan bir yol hiçbir istekle beklendiği gibi eşleşmez.
    /// </remarks>
    internal static bool IsPathLike(string path)
    {
        if (path.Length is 0 or > MaxPathLength || path[0] != '/' || path.Contains("//", StringComparison.Ordinal))
        {
            return false;
        }

        foreach (var c in path)
        {
            if (c is '?' or '#' || char.IsWhiteSpace(c) || char.IsControl(c))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsValidPattern(string pattern, [NotNullWhen(false)] out string? error)
    {
        if (pattern.Length is < 1 or > MaxRegexPathLength)
        {
            error = "Regex endpoint path must be 1-1024 characters.";
            return false;
        }

        // Daha önce doğrulanmış desen yeniden derlenmez (K-020/K-021 eki); bilinmeyen desen ValidateUncachedPattern'dan
        // geçer ve yalnız geçerliyse saklanır.
        return RoutePatternValidity.TryValidate(pattern, out error);
    }

    /// <summary>
    /// Desenin önbelleksiz doğrulaması (<see cref="RoutePatternValidity"/>'nin doğrulayıcısı): desen tek başına ve
    /// rota tablosunun sarmalamasıyla derlenmelidir. Geçerliyse null, değilse sabit hata iletisi döner.
    /// </summary>
    internal static string? ValidateUncachedPattern(string pattern)
    {
        // Desen tek başına derlenmelidir. Yalnız sarmalanmış hali derlemek, "a)|(b" gibi sarmalamayı kırıp anlamını
        // değiştiren girdileri geçirirdi.
        if (!SafeRegex.TryCreate(pattern, out _, out var error))
        {
            return error;
        }

        // Rota tablosu deseni sarmalanmış hâliyle derler: burada derlenmeyen metin deploy'da değil rota derlemesinde
        // hata verirdi. "(?x)a#c" tek başına derlenir, ama '#' yorumu sarmalamanın ")$" kısmını da yutar.
        return SafeRegex.TryCreate(EndpointRoute.Anchor(pattern), out _, out _)
            ? null
            : "Pattern cannot be anchored to the whole path (e.g. a trailing comment).";
    }

    private static bool IsValidUrl(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri)
        && (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
            || string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        && uri.Host.Length > 0
        // KeepDelimiter: "http://@h" gibi boş userinfo da '@' olarak görünür; Uri.UserInfo onu boş döndürür.
        && uri.GetComponents(UriComponents.UserInfo | UriComponents.KeepDelimiter, UriFormat.UriEscaped).Length == 0
        // Boş sorgu ("?") ve boş fragment ("#") da reddedilir.
        && uri.Query.Length == 0
        && uri.Fragment.Length == 0;

    // Kümedeki her metot bir bittir; tekrar denetimi ayırma yapmaz. Eşleşme ordinal ve büyük/küçük harf duyarlıdır.
    // RouteConflicts bit sırasını yuva sayar; yeni metot orada da yuva ister.
    internal static int MethodBit(string method) => method switch
    {
        "GET" => 1 << 0,
        "HEAD" => 1 << 1,
        "POST" => 1 << 2,
        "PUT" => 1 << 3,
        "DELETE" => 1 << 4,
        "PATCH" => 1 << 5,
        "OPTIONS" => 1 << 6,
        "TRACE" => 1 << 7,
        _ => 0,
    };

    // Geçici ret: alan ya da değer okunur, ama davranışı henüz yoktur. Yok saymak, kullanıcının beklediği yönlendirme,
    // kimlik ya da sınır kuralını sessizce düşürürdü (MR-12). Davranışı getiren görev yalnız kendi çağrısını siler.
    // Alan başına tek hata: alanın kendi kuralı varsa çağıran, reddi yalnız o kural hata vermediğinde ister.
    private static void RejectUnsupported(bool isRejected, string path, List<ConfigError> errors)
    {
        if (isRejected)
        {
            Add(errors, path, ConfigErrorCodes.UnsupportedValue, "Value is not supported in this version.");
        }
    }

    internal static string Item(string listPath, int index) =>
        string.Create(CultureInfo.InvariantCulture, $"{listPath}[{index}]");

    private static void Add(List<ConfigError> errors, string path, string code, string message) =>
        errors.Add(new ConfigError(path, code, message));
}
