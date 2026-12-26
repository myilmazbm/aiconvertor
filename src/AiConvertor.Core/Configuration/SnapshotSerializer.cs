using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text.Json;

namespace AiConvertor.Core.Configuration;

/// <summary>Yapılandırma snapshot'ını katı JSON biçimiyle okur ve yazar (docs/snapshot-bicimi.md).</summary>
public static partial class SnapshotSerializer
{
    /// <summary>
    /// Desteklenen tek şema sürümü. 1.0 yayımına kadar şema v1'de kalır; 1.0'dan sonra her alan ekleme ya da anlam
    /// değişikliği bu değeri artırır (docs/snapshot-bicimi.md → "Sürümleme", K-014).
    /// </summary>
    public const int CurrentSchemaVersion = 1;

    /// <summary>
    /// Serileştirilmiş snapshot'ın en büyük boyutu (UTF-8 bayt, 16 MiB). Gateway'in dosya kaynağı ve kontrol düzleminin
    /// dağıtım doğrulaması aynı sınırı uygular; aşım <c>snapshot_too_large</c>'dır.
    /// </summary>
    public const int MaxSnapshotBytes = 16 * 1024 * 1024;

    internal const int MaxDepth = 32;

    private const string RootPath = "$";
    private const string SchemaVersionPath = "$.schema_version";

    private const string MalformedMessage = "The document is not well-formed JSON.";
    private const string RootNotObjectMessage = "The document root must be a JSON object.";
    private const string UnpairedSurrogateMessage = "A string contains an unpaired UTF-16 surrogate escape.";
    private const string DuplicateSchemaVersionMessage = "schema_version must appear only once.";
    private const string UnsupportedSchemaVersionMessage = "schema_version is missing or not supported; expected 1.";
    private const string SchemaMismatchMessage = "The document does not match the snapshot schema.";
    private const string NullElementMessage = "List elements and map values must not be null.";

    private static ReadOnlySpan<byte> Utf8Bom => [0xEF, 0xBB, 0xBF];

    private static ReadOnlySpan<byte> SchemaVersionName => "schema_version"u8;

    /// <summary>
    /// UTF-8 JSON'dan snapshot okur. Başarısızlıkta <paramref name="error"/> ilk hatayı taşır; hata mesajı girdideki
    /// değeri içermez.
    /// </summary>
    public static bool TryDeserialize(
        ReadOnlySpan<byte> utf8Json,
        [NotNullWhen(true)] out ConfigSnapshot? snapshot,
        [NotNullWhen(false)] out ConfigError? error)
    {
        snapshot = null;

        if (utf8Json.StartsWith(Utf8Bom))
        {
            utf8Json = utf8Json[Utf8Bom.Length..];
        }

        // Sürüm, tam deserileştirmeden önce denetlenir: yeni sürümlü bir belge bu okuyucunun bilmediği alanlar
        // taşıyabilir ve "bilinmeyen alan" yerine "desteklenmeyen sürüm" olarak raporlanmalıdır.
        error = PreScan(utf8Json);
        if (error is not null)
        {
            return false;
        }

        ConfigSnapshot? result;
        try
        {
            result = JsonSerializer.Deserialize(utf8Json, SnapshotJsonContext.Default.ConfigSnapshot);
        }
        catch (JsonException ex)
        {
            // ex.Message girdideki değeri içerebilir; yalnız yol taşınır.
            error = new ConfigError(ex.Path ?? RootPath, ConfigErrorCodes.InvalidJson, SchemaMismatchMessage);
            return false;
        }

        if (result is null)
        {
            error = new ConfigError(RootPath, ConfigErrorCodes.InvalidJson, RootNotObjectMessage);
            return false;
        }

        // RespectNullableAnnotations koleksiyon öğelerini ve sözlük değerlerini kapsamaz; null öğeler burada yakalanır.
        var nullElementPath = FindNullElement(result);
        if (nullElementPath is not null)
        {
            error = new ConfigError(nullElementPath, ConfigErrorCodes.InvalidJson, NullElementMessage);
            return false;
        }

        snapshot = result;
        return true;
    }

    /// <summary>Snapshot'ı girintisiz UTF-8 JSON olarak yazar.</summary>
    public static byte[] Serialize(ConfigSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        return JsonSerializer.SerializeToUtf8Bytes(snapshot, SnapshotJsonContext.Default.ConfigSnapshot);
    }

    private static ConfigError? PreScan(ReadOnlySpan<byte> utf8Json)
    {
        var error = ScanSyntax(utf8Json, MaxDepth, out var scan);
        if (error is not null)
        {
            return error;
        }

        if (scan.Root != JsonTokenType.StartObject)
        {
            return new ConfigError(RootPath, ConfigErrorCodes.InvalidJson, RootNotObjectMessage);
        }

        if (scan.VersionCount > 1)
        {
            return new ConfigError(SchemaVersionPath, ConfigErrorCodes.InvalidJson, DuplicateSchemaVersionMessage);
        }

        if (!scan.VersionSupported)
        {
            return new ConfigError(
                SchemaVersionPath, ConfigErrorCodes.UnsupportedSchemaVersion, UnsupportedSchemaVersionMessage);
        }

        return null;
    }

    /// <summary>
    /// Belgenin tamamını sözdizimi için tarar (yorum, sondaki virgül, derinlik, eşi olmayan vekil kaçışı). Başarıda kök
    /// token tipini ve kök nesnedeki <c>schema_version</c> bilgisini verir; kök tipini ve sürümü çağıran denetler.
    /// </summary>
    private static ConfigError? ScanSyntax(ReadOnlySpan<byte> utf8Json, int maxDepth, out SyntaxScan scan)
    {
        scan = default;
        var reader = new Utf8JsonReader(utf8Json, new JsonReaderOptions
        {
            CommentHandling = JsonCommentHandling.Disallow,
            AllowTrailingCommas = false,
            MaxDepth = maxDepth,
        });

        var versionCount = 0;
        var versionSupported = false;
        var versionValueNext = false;
        JsonTokenType root;

        try
        {
            if (!reader.Read())
            {
                return new ConfigError(RootPath, ConfigErrorCodes.InvalidJson, MalformedMessage);
            }

            // Kök beklenen tipte değilse de belgenin geri kalanı okunur: sözdizimi hatası önce raporlanır.
            root = reader.TokenType;
            var rootIsObject = root == JsonTokenType.StartObject;
            do
            {
                // System.Text.Json eşi olmayan vekil kaçışını sessizce U+FFFD'ye çevirip kabul eder; katı okuyucu
                // yapılandırma değerini sessizce değiştiremeyeceği için bu, sözdizimi hatası sayılır.
                if (reader.ValueIsEscaped && HasUnpairedSurrogateEscape(reader.ValueSpan))
                {
                    return new ConfigError(RootPath, ConfigErrorCodes.InvalidJson, UnpairedSurrogateMessage);
                }

                if (versionValueNext)
                {
                    versionValueNext = false;
                    versionSupported = reader.TokenType == JsonTokenType.Number
                        && reader.TryGetInt32(out var version)
                        && version == CurrentSchemaVersion;
                }
                else if (rootIsObject
                    && reader.TokenType == JsonTokenType.PropertyName
                    && reader.CurrentDepth == 1
                    && reader.ValueTextEquals(SchemaVersionName))
                {
                    // Yalnız kök nesnenin (derinlik 1) schema_version anahtarı sürümdür; iç nesnelerdeki aynı adlı
                    // anahtar tam deserileştirmede bilinmeyen alan olarak reddedilir.
                    versionCount++;
                    versionValueNext = true;
                }
            }
            while (reader.Read());
        }
        catch (JsonException)
        {
            return new ConfigError(RootPath, ConfigErrorCodes.InvalidJson, MalformedMessage);
        }

        scan = new SyntaxScan(root, versionCount, versionSupported);
        return null;
    }

    /// <summary>
    /// Kaçışlı bir dizenin ham baytlarında (<c>ValueSpan</c>) eşi olmayan <c>\uD800</c>–<c>\uDFFF</c> kaçışı arar.
    /// Yüksek vekil kaçışının hemen ardından düşük vekil kaçışı gelmelidir; düşük vekil kaçışı yalnız böyle bir çiftin
    /// ikinci yarısı olabilir.
    /// </summary>
    internal static bool HasUnpairedSurrogateEscape(ReadOnlySpan<byte> rawValue)
    {
        var expectLowSurrogate = false;
        var i = 0;
        while (i < rawValue.Length)
        {
            if (rawValue[i] != (byte)'\\')
            {
                if (expectLowSurrogate)
                {
                    return true;
                }

                i++;
                continue;
            }

            // Okuyucu kaçışları doğrulamıştır; sınır denetimleri yine de istisna olasılığını kapatır.
            if (i + 1 >= rawValue.Length)
            {
                return true;
            }

            if (rawValue[i + 1] != (byte)'u')
            {
                if (expectLowSurrogate)
                {
                    return true;
                }

                i += 2;
                continue;
            }

            if (i + 6 > rawValue.Length || !TryParseHex4(rawValue.Slice(i + 2, 4), out var unit))
            {
                return true;
            }

            i += 6;
            if (expectLowSurrogate)
            {
                if (!char.IsLowSurrogate(unit))
                {
                    return true;
                }

                expectLowSurrogate = false;
            }
            else if (char.IsHighSurrogate(unit))
            {
                expectLowSurrogate = true;
            }
            else if (char.IsLowSurrogate(unit))
            {
                return true;
            }
        }

        return expectLowSurrogate;
    }

    private static bool TryParseHex4(ReadOnlySpan<byte> hex, out char value)
    {
        var result = 0;
        foreach (var b in hex)
        {
            var digit = b switch
            {
                >= (byte)'0' and <= (byte)'9' => b - '0',
                >= (byte)'a' and <= (byte)'f' => b - 'a' + 10,
                >= (byte)'A' and <= (byte)'F' => b - 'A' + 10,
                _ => -1,
            };
            if (digit < 0)
            {
                value = default;
                return false;
            }

            result = (result << 4) | digit;
        }

        value = (char)result;
        return true;
    }

    // Arama model sırasıyla yapılır; ilk null öğenin yolu döner.
    private static string? FindNullElement(ConfigSnapshot snapshot)
    {
        var path = FindNullInEnvironment(snapshot.Environment, "$.environment")
            ?? FindNull(snapshot.Variables, "$.variables", SnapshotValidator.IsVariableName)
            ?? FindNull(snapshot.Policies, "$.policies")
            ?? FindNull(snapshot.ErrorTemplates, "$.error_templates", SnapshotValidator.IsTemplateKey);
        if (path is not null)
        {
            return path;
        }

        var proxies = snapshot.Proxies;
        for (var i = 0; i < proxies.Count; i++)
        {
            var proxyPath = SnapshotValidator.Item("$.proxies", i);
            path = proxies[i] is { } proxy ? FindNullInProxy(proxy, proxyPath) : proxyPath;
            if (path is not null)
            {
                return path;
            }
        }

        return null;
    }

    // Snapshot ve ortam parçası aynı aramayı kullanır; yol, ortamın bulunduğu yerden (path) başlar.
    private static string? FindNullInEnvironment(EnvironmentDefinition environment, string path) =>
        FindNull(environment.TrustedProxies, path + ".trusted_proxies")
        ?? FindNull(environment.TrustedForwardedHosts, path + ".trusted_forwarded_hosts")
        ?? FindNull(environment.Outbound.Allow, path + ".outbound.allow")
        ?? FindNull(environment.Outbound.Deny, path + ".outbound.deny")
        ?? (environment.Tls is { } tls
            ? FindNull(tls.Keystores, path + ".tls.keystores", ConfigNames.IsIdentifier)
                ?? FindNull(tls.Truststores, path + ".tls.truststores", ConfigNames.IsIdentifier)
            : null);

    // Snapshot ve proxy parçası aynı aramayı kullanır; yol, proxy'nin bulunduğu yerden (path) başlar.
    private static string? FindNullInProxy(ApiProxy proxy, string path)
    {
        if (proxy.Metadata is { } metadata && FindNull(metadata.Categories, path + ".metadata.categories") is { } inMetadata)
        {
            return inMetadata;
        }

        if (proxy.ClientRoute is { } clientRoute)
        {
            var inClientRoute = FindNull(clientRoute.Paths, path + ".client_route.paths")
                ?? FindNull(clientRoute.Hosts, path + ".client_route.hosts")
                ?? FindNull(clientRoute.Headers, path + ".client_route.headers");
            if (inClientRoute is not null)
            {
                return inClientRoute;
            }
        }

        var endpoints = proxy.Endpoints;
        for (var j = 0; j < endpoints.Count; j++)
        {
            var endpointPath = SnapshotValidator.Item(path + ".endpoints", j);
            if (endpoints[j] is not { } endpoint)
            {
                return endpointPath;
            }

            var found = FindNull(endpoint.Methods, endpointPath + ".methods")
                ?? FindNull(endpoint.Policies, endpointPath + ".policies")
                ?? FindNull(endpoint.GlobalPolicies, endpointPath + ".global_policies")
                ?? (endpoint.Soap is { } soap ? FindNull(soap.Operations, endpointPath + ".soap.operations") : null);
            if (found is not null)
            {
                return found;
            }
        }

        return FindNull(proxy.Upstream.Targets, path + ".upstream.targets")
            ?? (proxy.Upstream.Connection?.RedirectOrigins is { } redirectOrigins
                ? FindNull(redirectOrigins, path + ".upstream.connection.redirect_origins")
                : null)
            ?? FindNull(proxy.Policies, path + ".policies")
            ?? FindNull(proxy.GlobalPolicies, path + ".global_policies")
            ?? FindNull(proxy.ErrorTemplates, path + ".error_templates", SnapshotValidator.IsTemplateKey);
    }

    private static string? FindNull<T>(IReadOnlyList<T> list, string listPath)
        where T : class
    {
        for (var i = 0; i < list.Count; i++)
        {
            if (list[i] is null)
            {
                return string.Create(CultureInfo.InvariantCulture, $"{listPath}[{i}]");
            }
        }

        return null;
    }

    // Anahtar, kullanıcı denetimindedir (satır sonu, '.', '[' içerebilir); yalnız ad kuralına uyan anahtar yola
    // eklenir, uymayanın hatası sözlüğün kendi yolunda raporlanır. Sözlükler ordinal anahtar sırasıyla gezilir.
    private static string? FindNull<T>(
        IReadOnlyDictionary<string, T> dictionary, string dictionaryPath, Func<string, bool> isSafeKey)
        where T : class
    {
        foreach (var (key, value) in dictionary)
        {
            if (value is null)
            {
                return isSafeKey(key) ? dictionaryPath + "." + key : dictionaryPath;
            }
        }

        return null;
    }

    /// <summary>Sözdizimi taramasının sonucu: kök token tipi ve kök nesnedeki <c>schema_version</c> bilgisi.</summary>
    private readonly record struct SyntaxScan(JsonTokenType Root, int VersionCount, bool VersionSupported);
}
