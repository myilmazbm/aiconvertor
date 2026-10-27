using System.Buffers;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Security;
using AiConvertor.Identity;
using AiConvertor.Identity.Tokens;
using AiConvertor.Policies.Configuration;
using AiConvertor.Policies.External;
using AiConvertor.Spi.Policies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace AiConvertor.Policies.Authentication;

/// <summary>
/// <c>jwt</c>: <c>Authorization: Bearer</c> ile gelen erişim token'ını doğrular (FR-4.1 JWT/JWKS, RFC 6750;
/// docs/politikalar.md "jwt"). Yerel kipte (<c>jwks_url</c> yok) yalnız bu ortamda Worker'ın token ucundan verilen token,
/// Worker'ın etkin kimlik dizinine göre kabul edilir. Uzak kipte dış kimlik sağlayıcısının token'ı, IdP'nin Outbound
/// Guard'dan geçerek çekilen ve süreç geneli önbellekte tutulan JWKS'iyle doğrulanır (<see cref="JwksCache"/>).
/// Yapılandırma secret taşımaz.
/// </summary>
/// <remarks>Kurucu kuralı <see cref="ApiKeyPolicyFactory"/>'dekiyle aynıdır.</remarks>
internal sealed class JwtPolicyFactory(IServiceProvider services) : IPolicyFactory
{
    internal const int MaxJwksUrlLength = 2_048;
    internal const int MaxValueLength = 1_024;
    internal const int MaxAudiences = 16;

    private const string JwksUrlField = "jwks_url";
    private const string RemoteOnlyMessage = "Property is allowed only with jwks_url.";

    // Uzak kipin jwks_url dışındaki alanları, tablo sırasıyla; strip_credential iki kipte de geçerlidir.
    private static readonly string[] RemoteFields =
        ["issuer", "audiences", "algorithms", "clock_skew_seconds", "cache_seconds", "negative_cache_seconds", "truststore"];

    private static readonly string[] KnownFields = [JwksUrlField, .. RemoteFields, "strip_credential"];

    private static readonly string[] DefaultAlgorithms = ["RS256", "ES256"];

    public string Type => "jwt";

    public PolicyCategory Category => PolicyCategory.Security;

    public PolicyBodyAccess BodyAccess => PolicyBodyAccess.None;

    public IReadOnlyList<ConfigError> Validate(JsonElement config, string configPath) =>
        Read(config, configPath, out _, out _).Errors;

    public IPolicy Create(JsonElement config, PolicyCreateContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (Read(config, "$", out var strip, out var remote).HasErrors)
        {
            throw new InvalidOperationException("Policy config is invalid.");
        }

        var timeProvider = services.GetRequiredService<TimeProvider>();
        if (remote is null)
        {
            return new JwtPolicy(services.GetRequiredService<IdentitySetActivator>(),
                ApiKeyPolicyFactory.RequireEnvironment(context), timeProvider, strip);
        }

        // Ad Core doğrulamasında denetlenir; derlemede yoksa kurulum fail-closed durur.
        var truststore = remote.Truststore is not { } name ? null
            : context.Truststores.TryGetValue(name, out var certificates) ? CertificateBundle.FromDer(certificates)
            : throw new InvalidOperationException("The truststore is not defined.");
        var validator = new RemoteJwtValidator(services.GetRequiredService<JwksCache>(),
            new JwksSource(remote.Url, truststore), remote.Rules, remote.Timing, context.ScopeKey, timeProvider);
        return new JwtPolicy(null, null, timeProvider, strip, validator);
    }

    private static PolicyConfigReader Read(JsonElement config, string path, out bool strip, out RemoteSettings? remote)
    {
        var reader = new PolicyConfigReader();
        strip = true;
        remote = null;
        if (!reader.BeginObject(config, path, KnownFields))
        {
            return reader;
        }

        if (config.TryGetProperty(JwksUrlField, out _))
        {
            remote = ReadRemote(reader, config, path);
        }
        else
        {
            foreach (var name in RemoteFields)
            {
                if (config.TryGetProperty(name, out _))
                {
                    reader.Add(PolicyConfigReader.Child(path, name), ConfigErrorCodes.InvalidPolicyConfig, RemoteOnlyMessage);
                }
            }
        }

        strip = reader.ReadBoolean(config, path, "strip_credential", defaultValue: true);
        return reader;
    }

    // Tablo sırasıyla, alan başına tek hata. Hata varsa null.
    private static RemoteSettings? ReadRemote(PolicyConfigReader reader, JsonElement config, string path)
    {
        var url = reader.ReadString(config, path, JwksUrlField, null, CheckExternalUrl);
        var issuer = reader.ReadString(config, path, "issuer", null, CheckIssuer);
        var audiences = reader.ReadStringArray(config, path, "audiences", MaxAudiences, CheckLength, minLength: 1,
            required: true);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var algorithms = config.TryGetProperty("algorithms", out _)
            ? reader.ReadStringArray(config, path, "algorithms", ExternalTokens.SupportedAlgorithms.Count,
                value => CheckAlgorithm(value, seen), minLength: 1)
            : DefaultAlgorithms;
        var skew = reader.ReadInt64(config, path, "clock_skew_seconds", 0, 300, 60);
        var cache = reader.ReadInt64(config, path, "cache_seconds", 60, 86_400, 300);
        var negative = reader.ReadInt64(config, path, "negative_cache_seconds", 5, 300, 30);
        var truststore = config.TryGetProperty("truststore", out _)
            ? reader.ReadString(config, path, "truststore", null, static _ => null)
            : null;
        if (reader.HasErrors)
        {
            return null;
        }

        return new RemoteSettings(new Uri(url!, UriKind.Absolute),
            new ExternalTokenRules(issuer!, audiences, algorithms, TimeSpan.FromSeconds(skew)),
            new JwksTiming(TimeSpan.FromSeconds(cache), TimeSpan.FromSeconds(negative)), truststore);
    }

    /// <summary>Dış kimlik sağlayıcısı adresinin kuralı; oauth2-introspection'ın <c>introspection_url</c>'i de kullanır.</summary>
    internal static ValueIssue? CheckExternalUrl(string value) =>
        value.Length > MaxJwksUrlLength ? new(ConfigErrorCodes.OutOfRange, "Value must be at most 2048 characters.")
        : IsExternalUrl(value) ? null
        : new(ConfigErrorCodes.InvalidPolicyConfig, "Value must be an absolute https URL without user info or fragment.");

    // Yalnız yazdırılabilir ASCII (boşluk ve ters bölü yok), https şeması, boş da olsa userinfo yok, fragment yok.
    private static bool IsExternalUrl(string value)
    {
        const string Prefix = "https://";
        if (!value.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase)
            || value.AsSpan().ContainsAnyExceptInRange('!', '~')
            || value.Contains('\\', StringComparison.Ordinal)
            || value.Contains('#', StringComparison.Ordinal)
            || !Uri.TryCreate(value, UriKind.Absolute, out var uri)
            || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal))
        {
            return false;
        }

        var authority = value.AsSpan(Prefix.Length);
        var end = authority.IndexOfAny('/', '?');
        return !(end < 0 ? authority : authority[..end]).Contains('@');
    }

    /// <summary>1–1024 karakter kuralı; oauth2-introspection'ın <c>client_secret</c>'ı da kullanır.</summary>
    internal static ValueIssue? CheckLength(string value) =>
        value.Length is 0 or > MaxValueLength ? new(ConfigErrorCodes.OutOfRange, "Value must be 1 to 1024 characters.") : null;

    /// <summary>
    /// <c>issuer</c> kuralı: önce uzunluk (<see cref="CheckLength"/>), sonra denetim karakteri (U+0000–U+001F, U+007F) yok;
    /// oauth2-introspection da kullanır. Tüketici id'si issuer ‖ 0x00'dan türer (K-031 (j)); Identity'nin
    /// <c>ExternalTokenRules</c> kuralı aynıdır.
    /// </summary>
    internal static ValueIssue? CheckIssuer(string value) =>
        CheckLength(value)
        ?? (value.AsSpan().ContainsAnyInRange('\u0000', '\u001F') || value.Contains('\u007F', StringComparison.Ordinal)
            ? new(ConfigErrorCodes.InvalidValue, "issuer must not contain control characters.")
            : null);

    private static ValueIssue? CheckAlgorithm(string value, HashSet<string> seen) =>
        !ExternalTokens.SupportedAlgorithms.Contains(value)
            ? new(ConfigErrorCodes.InvalidPolicyConfig, "Value is not a supported algorithm.")
            : !seen.Add(value) ? new(ConfigErrorCodes.InvalidPolicyConfig, "Value is a duplicate.") : null;

    private sealed record RemoteSettings(Uri Url, ExternalTokenRules Rules, JwksTiming Timing, string? Truststore);
}

/// <summary>
/// Karar sırası: (yerel kipte) hazır dizin yok (<see cref="IdentitySetActivator.ReadyIndex"/>) → 503 <c>ERR-501</c>;
/// <c>Authorization</c> yok ya da şeması
/// <c>Bearer</c> değil → 401 <c>ERR-401</c>; birden çok <c>Authorization</c> satırı, 8 192 karakteri aşan ya da
/// doğrulanamayan token → 401 <c>ERR-404</c> (<c>error="invalid_token"</c>, neden yansımaz); (uzak kipte) anahtar kümesi
/// alınamadı → 401 <c>ERR-407</c>; istekte bağlı başka tüketici → 401 <c>ERR-402</c>. Ayrıştırma ve ret sonuçları
/// <see cref="BearerToken"/>'dadır. Başarıda tüketici, kimlik bilgisi ve <c>jwt</c> yöntemi isteğe bağlanır.
/// </summary>
/// <param name="activator">Yerel kipin kimlik kümesi; uzak kipte null.</param>
/// <param name="environment">Yerel kipte politikanın derlendiği snapshot'ın ortamı; uzak kipte null (ortam kullanılmaz).</param>
/// <param name="remote">Uzak kipin doğrulayıcısı; yerel kipte null.</param>
internal sealed class JwtPolicy(IdentitySetActivator? activator, string? environment, TimeProvider timeProvider,
    bool stripCredential, RemoteJwtValidator? remote = null) : IPolicy
{
    /// <summary><see cref="AuthenticatedConsumer.Method"/> değeri.</summary>
    internal const string Method = "jwt";

    public ValueTask<PolicyOutcome> OnRequestAsync(PolicyContext context, CancellationToken cancellationToken)
    {
        // Uzak kip kimlik kümesini beklemez. Yerel kipte dizin bir kez okunur; doğrulama aynı dizinle yapılır.
        var index = remote is null ? activator!.ReadyIndex(environment!) : null;
        if (remote is null && index is null)
        {
            return new(IdentityNotReady.Outcome);
        }

        if (!BearerToken.TryRead(context.HttpContext.Request, out var token, out var rejection))
        {
            return new(rejection);
        }

        return remote is not null ? remote.ValidateAsync(context.HttpContext, token, cancellationToken)
            : ValidateAsync(index!, context.HttpContext, token, cancellationToken);
    }

    // Upstream denemesi başına çağrılır; silme idempotenttir.
    public ValueTask OnBackendRequestAsync(PolicyContext context, HttpRequestHeaders headers,
        CancellationToken cancellationToken)
    {
        if (stripCredential && headers.NonValidated.Contains("Authorization"))
        {
            headers.Remove("Authorization");
        }

        return ValueTask.CompletedTask;
    }

    private async ValueTask<PolicyOutcome> ValidateAsync(IdentityIndex index, HttpContext httpContext, string token,
        CancellationToken cancellationToken)
    {
        var result = await AccessTokens.ValidateAsync(index, token, timeProvider.GetUtcNow(), cancellationToken)
            .ConfigureAwait(false);
        if (!result.IsValid)
        {
            return BearerToken.Invalid;
        }

        return AuthenticatedConsumer.TrySet(httpContext, result.ConsumerId!, result.ClientId!, Method)
            ? PolicyOutcome.Continue
            : BearerToken.OtherConsumer;
    }
}

/// <summary>
/// jwt uzak kipinin doğrulayıcısı. Kurallar ve tüketici id'sinin öneki politika kurulurken bir kez hazırlanır.
/// Tüketici: <see cref="ExternalConsumerIds"/> kuralıyla <c>"sub:"</c> önekli özne, <c>CredentialId = "jwks:" + kid</c>,
/// yöntem <c>jwt</c>.
/// </summary>
internal sealed class RemoteJwtValidator
{
    private const string CredentialPrefix = "jwks:";

    private readonly JwksCache _cache;
    private readonly JwksSource _source;
    private readonly ExternalTokenRules _rules;
    private readonly JwksTiming _timing;
    private readonly string _scopeKey;
    private readonly TimeProvider _timeProvider;
    private readonly ExternalConsumerIds _consumers;

    internal RemoteJwtValidator(JwksCache cache, JwksSource source, ExternalTokenRules rules, JwksTiming timing,
        string scopeKey, TimeProvider timeProvider)
    {
        _cache = cache;
        _source = source;
        _rules = rules;
        _timing = timing;
        _scopeKey = scopeKey;
        _timeProvider = timeProvider;
        _consumers = new ExternalConsumerIds(rules.Issuer);
    }

    internal async ValueTask<PolicyOutcome> ValidateAsync(HttpContext httpContext, string token,
        CancellationToken cancellationToken)
    {
        var keys = await _cache.GetAsync(_source, _timing, _scopeKey, null, cancellationToken).ConfigureAwait(false);
        if (keys is null)
        {
            return BearerToken.Unavailable;
        }

        var result = await ExternalTokens.ValidateAsync(keys, token, _rules, _timeProvider.GetUtcNow(), cancellationToken)
            .ConfigureAwait(false);
        if (result.Failure is ExternalTokenFailure.UnknownKid)
        {
            // IdP anahtarı döndürmüş olabilir: önbellek negatif pencere kuralıyla en çok bir yenileme yapar.
            var refreshed = await _cache.GetAsync(_source, _timing, _scopeKey, keys, cancellationToken)
                .ConfigureAwait(false);
            if (refreshed is null)
            {
                return BearerToken.Unavailable;
            }

            if (!ReferenceEquals(refreshed, keys))
            {
                result = await ExternalTokens.ValidateAsync(refreshed, token, _rules, _timeProvider.GetUtcNow(),
                    cancellationToken).ConfigureAwait(false);
            }
        }

        if (!result.IsValid)
        {
            return BearerToken.Invalid;
        }

        var consumerId = _consumers.Create(ExternalConsumerIds.SubjectKind, result.Subject!);
        return AuthenticatedConsumer.TrySet(httpContext, consumerId, CredentialPrefix + result.KeyId, JwtPolicy.Method)
            ? PolicyOutcome.Continue
            : BearerToken.OtherConsumer;
    }
}

/// <summary>
/// Dış kimliğin tüketici id'si (K-031 (j)): <c>"ext:" + hex(SHA-256(UTF-8(issuer) ‖ 0x00 ‖ UTF-8(tür ‖ değer))[..16])</c>,
/// küçük harf, 32 karakter. Tür <see cref="SubjectKind"/> (özne, <c>sub</c>) ya da <see cref="ClientKind"/> (istemci,
/// <c>client_id</c>) önekidir. jwt uzak kipi ve oauth2-introspection aynı kuralı kullanır: aynı yayıncının aynı öznesi iki
/// yöntemde aynı tüketicidir; yayıncı config'teki <c>issuer</c>'dır.
/// </summary>
internal sealed class ExternalConsumerIds(string issuer)
{
    internal const string SubjectKind = "sub:";
    internal const string ClientKind = "cid:";

    private const string Prefix = "ext:";

    // Yayıncı ve ayırıcı politika kurulurken bir kez kodlanır.
    private readonly byte[] _issuer = [.. Encoding.UTF8.GetBytes(issuer), 0x00];

    internal string Create(string kind, string value)
    {
        var length = _issuer.Length + Encoding.UTF8.GetByteCount(kind) + Encoding.UTF8.GetByteCount(value);
        var buffer = ArrayPool<byte>.Shared.Rent(length);
        try
        {
            _issuer.CopyTo(buffer, 0);
            var written = _issuer.Length + Encoding.UTF8.GetBytes(kind, buffer.AsSpan(_issuer.Length));
            Encoding.UTF8.GetBytes(value, buffer.AsSpan(written));
            Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
            SHA256.HashData(buffer.AsSpan(0, length), hash);
            return Prefix + Convert.ToHexStringLower(hash[..16]);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}
