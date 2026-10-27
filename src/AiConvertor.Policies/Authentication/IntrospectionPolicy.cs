using System.Collections.Frozen;
using System.Net.Http.Headers;
using System.Text.Json;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Security;
using AiConvertor.Policies.Configuration;
using AiConvertor.Policies.External;
using AiConvertor.Spi.Policies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace AiConvertor.Policies.Authentication;

/// <summary>
/// <c>oauth2-introspection</c>: <c>Authorization: Bearer</c> ile gelen token'ı kimlik sağlayıcısının introspection ucuna
/// sorar (FR-4.1, RFC 7662; docs/politikalar.md "oauth2-introspection"). Çağrı Outbound Guard'dan geçer, istemci
/// <c>Authorization: Basic</c> ile kimlik doğrular (RFC 6749 §2.3.1); sonuçlar süreç geneli önbellektedir
/// (<see cref="IntrospectionCache"/>). <c>client_secret</c> Core'un ayrılmış alanıdır: snapshot'ta yalnız <c>${AD}</c>
/// başvurusudur, fabrika çözülmüş değeri alır.
/// </summary>
/// <remarks>Kurucu kuralı <see cref="ApiKeyPolicyFactory"/>'dekiyle aynıdır.</remarks>
internal sealed class IntrospectionPolicyFactory(IServiceProvider services) : IPolicyFactory
{
    internal const int MaxClientIdLength = 256;

    /// <summary><c>negative_cache_seconds</c>'ın üst sınırı; önbelleğin uç kaydı tutma süresi de buradan türer (6bM2-4).</summary>
    internal const int MaxNegativeCacheSeconds = 300;

    // Tablo sırasıyla.
    private static readonly string[] KnownFields =
    [
        "introspection_url", "issuer", "audiences", "client_id", "client_secret", "truststore", "cache_seconds",
        "negative_cache_seconds", "timeout_seconds", "strip_credential",
    ];

    public string Type => "oauth2-introspection";

    public PolicyCategory Category => PolicyCategory.Security;

    public PolicyBodyAccess BodyAccess => PolicyBodyAccess.None;

    public IReadOnlyList<ConfigError> Validate(JsonElement config, string configPath) =>
        Read(config, configPath, out _).Errors;

    public IPolicy Create(JsonElement config, PolicyCreateContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (Read(config, "$", out var settings).HasErrors)
        {
            throw new InvalidOperationException("Policy config is invalid.");
        }

        // Ad Core doğrulamasında denetlenir; derlemede yoksa kurulum fail-closed durur.
        var truststore = settings!.Truststore is not { } name ? null
            : context.Truststores.TryGetValue(name, out var certificates) ? CertificateBundle.FromDer(certificates)
            : throw new InvalidOperationException("The truststore is not defined.");
        return new IntrospectionPolicy(services.GetRequiredService<IntrospectionCache>(),
            new IntrospectionEndpoint(settings.Url, truststore, settings.ClientId, settings.ClientSecret),
            settings.Timing, new ExternalConsumerIds(settings.Issuer), settings.Issuer, settings.Audiences,
            context.ScopeKey, services.GetRequiredService<TimeProvider>(), settings.StripCredential);
    }

    // Tablo sırasıyla, alan başına tek hata. Hata varsa settings null. Mesajlar değer içermez (client_secret).
    private static PolicyConfigReader Read(JsonElement config, string path, out Settings? settings)
    {
        var reader = new PolicyConfigReader();
        settings = null;
        if (!reader.BeginObject(config, path, KnownFields))
        {
            return reader;
        }

        var url = reader.ReadString(config, path, "introspection_url", null, JwtPolicyFactory.CheckExternalUrl);
        var issuer = reader.ReadString(config, path, "issuer", null, JwtPolicyFactory.CheckIssuer);
        var audiences = reader.ReadStringArray(config, path, "audiences", JwtPolicyFactory.MaxAudiences,
            JwtPolicyFactory.CheckLength, minLength: 1, required: true);
        var clientId = reader.ReadString(config, path, "client_id", null, CheckClientId);
        var secret = reader.ReadString(config, path, "client_secret", null, JwtPolicyFactory.CheckLength);
        var truststore = config.TryGetProperty("truststore", out _)
            ? reader.ReadString(config, path, "truststore", null, static _ => null)
            : null;
        var cache = reader.ReadInt64(config, path, "cache_seconds", 0, 3_600, 60);
        var negative = reader.ReadInt64(config, path, "negative_cache_seconds", 0, MaxNegativeCacheSeconds, 10);
        var timeout = reader.ReadInt64(config, path, "timeout_seconds", 1, 30, 5);
        var strip = reader.ReadBoolean(config, path, "strip_credential", defaultValue: true);
        if (!reader.HasErrors)
        {
            settings = new Settings(new Uri(url!, UriKind.Absolute), issuer!,
                audiences.ToFrozenSet(StringComparer.Ordinal), clientId!, secret!, truststore,
                new IntrospectionTiming(TimeSpan.FromSeconds(cache), TimeSpan.FromSeconds(negative),
                    TimeSpan.FromSeconds(timeout)), strip);
        }

        return reader;
    }

    private static ValueIssue? CheckClientId(string value) =>
        value.Length is 0 or > MaxClientIdLength
            ? new(ConfigErrorCodes.OutOfRange, "Value must be 1 to 256 characters.")
            : null;

    // Kayıt değil sınıftır: kayıt metni (ToString) secret'ı yazardı.
    private sealed class Settings(Uri url, string issuer, FrozenSet<string> audiences, string clientId,
        string clientSecret, string? truststore, IntrospectionTiming timing, bool stripCredential)
    {
        public Uri Url { get; } = url;

        public string Issuer { get; } = issuer;

        public FrozenSet<string> Audiences { get; } = audiences;

        public string ClientId { get; } = clientId;

        public string ClientSecret { get; } = clientSecret;

        public string? Truststore { get; } = truststore;

        public IntrospectionTiming Timing { get; } = timing;

        public bool StripCredential { get; } = stripCredential;
    }
}

/// <summary>
/// Karar sırası: <c>Authorization</c> yok ya da şeması <c>Bearer</c> değil → 401 <c>ERR-401</c>; birden çok satır, boş,
/// 8 192 karakteri aşan ya da <c>b64token</c> sözdizimine uymayan token (<see cref="BearerToken.IsB64Token"/>) → 401
/// <c>ERR-404</c> (uca sorulmaz); uç doğrulayamadı (hata, hata penceresi, eşzamanlı çağrı tavanı) → 401 <c>ERR-407</c>;
/// <c>active: false</c>, erişim token'ı olmayan tür ya da <c>cnf</c>'li yanıt (<see cref="IntrospectionResult.TryParse"/>)
/// ya da geçmiş <c>exp</c> → 401 <c>ERR-404</c>; yanıtın <c>iss</c>'i <c>issuer</c>'dan farklı → 401 <c>ERR-404</c>; <c>aud</c> yok ya da
/// <c>audiences</c>'tan hiçbirini içermiyor → 401 <c>ERR-404</c>; istekte bağlı başka tüketici → 401 <c>ERR-402</c>.
/// Kimlik kümesi beklenmez.
/// </summary>
/// <remarks>
/// <para>Yayıncı ve kitle karar anında, politika başına denetlenir: önbellek girdisi uç anahtarı başına paylaşılır ve
/// farklı kitleli politikalar aynı sonucu kendi kurallarıyla değerlendirir (RFC 9700 §2.3).</para>
/// <para>Tüketici (K-031 (j)): özne <c>sub</c> varsa <c>"sub:" + sub</c>, yoksa <c>client_id</c> varsa
/// <c>"cid:" + client_id</c>'dir (<see cref="ExternalConsumerIds"/>); ikisi de yoksa tüketici bağlanmaz. Kimlik bilgisi
/// id'si ve yöntem <c>introspection</c>'dır.</para>
/// </remarks>
/// <param name="issuer">Config'in <c>issuer</c>'ı; yanıtta <c>iss</c> varsa ona ordinal eşit olmalıdır.</param>
/// <param name="audiences">Config'in <c>audiences</c>'ı (ordinal).</param>
internal sealed class IntrospectionPolicy(IntrospectionCache cache, IntrospectionEndpoint endpoint,
    IntrospectionTiming timing, ExternalConsumerIds consumers, string issuer, FrozenSet<string> audiences,
    string scopeKey, TimeProvider timeProvider, bool stripCredential) : IPolicy
{
    /// <summary><see cref="AuthenticatedConsumer.Method"/> değeri.</summary>
    internal const string Method = "introspection";

    /// <summary><see cref="AuthenticatedConsumer.CredentialId"/> değeri.</summary>
    internal const string CredentialId = "introspection";

    // Sözdizimi uca sormadan denetlenir: IdP'nin ya da WAF'ın reddedebileceği karakterler uca hiç gitmez (6bG-1).
    public ValueTask<PolicyOutcome> OnRequestAsync(PolicyContext context, CancellationToken cancellationToken) =>
        !BearerToken.TryRead(context.HttpContext.Request, out var token, out var rejection) ? new(rejection)
        : !BearerToken.IsB64Token(token) ? new(BearerToken.Invalid)
        : DecideAsync(context.HttpContext, token, cancellationToken);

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

    private async ValueTask<PolicyOutcome> DecideAsync(HttpContext httpContext, string token,
        CancellationToken cancellationToken)
    {
        var result = await cache.GetAsync(endpoint, timing, scopeKey, token, cancellationToken).ConfigureAwait(false);
        if (result is null)
        {
            return BearerToken.Unavailable;
        }

        if (!result.Active || result.Expires <= timeProvider.GetUtcNow())
        {
            return BearerToken.Invalid;
        }

        // iss'siz yanıt kabul edilir (RFC 7662 §2.2'de isteğe bağlıdır); aud'suz yanıt reddedilir: aynı IdP'nin başka
        // kaynak sunucusu için verdiği token ancak kitleyle ayırt edilir.
        if ((result.Issuer is { } responseIssuer && !string.Equals(responseIssuer, issuer, StringComparison.Ordinal))
            || !HasAudience(result.Audiences))
        {
            return BearerToken.Invalid;
        }

        if (result.Subject is not { } subject)
        {
            return PolicyOutcome.Continue;
        }

        var kind = result.SubjectIsClientId ? ExternalConsumerIds.ClientKind : ExternalConsumerIds.SubjectKind;
        return AuthenticatedConsumer.TrySet(httpContext, consumers.Create(kind, subject), CredentialId, Method)
            ? PolicyOutcome.Continue
            : BearerToken.OtherConsumer;
    }

    // Boş liste kitle yok demektir.
    private bool HasAudience(IReadOnlyList<string> values)
    {
        for (var i = 0; i < values.Count; i++)
        {
            if (audiences.Contains(values[i]))
            {
                return true;
            }
        }

        return false;
    }
}
