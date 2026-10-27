using System.Net.Http.Headers;
using System.Text.Json;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Errors;
using AiConvertor.Core.Security;
using AiConvertor.Policies.Configuration;
using AiConvertor.Spi.Policies;

namespace AiConvertor.Policies.Authentication;

/// <summary>
/// <c>proxy-key</c>: isteği proxy'nin anahtarıyla doğrular (FR-1.4, K-034 (h); docs/politikalar.md "proxy-key").
/// Kimlik bilgisi <c>Authorization: Basic</c> ile gelen <c>client_id:secret</c>'tır (RFC 7617). Anahtar config'te değil,
/// <see cref="PolicyCreateContext.ProxyKey"/>'dedir; config yalnız <c>strip_credential</c> taşır ve secret içermez.
/// </summary>
/// <remarks>Kurucu servis almaz: politika ne kimlik kümesini ne de bir çalışma servisini kullanır.</remarks>
internal sealed class ProxyKeyPolicyFactory : IPolicyFactory
{
    public string Type => ProxyKeySettings.PolicyType;

    public PolicyCategory Category => PolicyCategory.Security;

    public PolicyBodyAccess BodyAccess => PolicyBodyAccess.None;

    public IReadOnlyList<ConfigError> Validate(JsonElement config, string configPath) =>
        Read(config, configPath, out _).Errors;

    public IPolicy Create(JsonElement config, PolicyCreateContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return Read(config, "$", out var strip).HasErrors
            ? throw new InvalidOperationException("Policy config is invalid.")
            : new ProxyKeyPolicy(context.ProxyKey, strip);
    }

    private static PolicyConfigReader Read(JsonElement config, string path, out bool strip)
    {
        var reader = new PolicyConfigReader();
        strip = true;
        if (reader.BeginObject(config, path, ["strip_credential"]))
        {
            strip = reader.ReadBoolean(config, path, "strip_credential", defaultValue: true);
        }

        return reader;
    }
}

/// <summary>
/// Karar sırası: <c>Authorization</c> yok ya da şeması <c>Basic</c> değil → 401 <c>ERR-401</c>; birden çok satır, 1 024
/// karakteri aşan, base64 ya da UTF-8 olmayan, <c>:</c> içermeyen değer (<see cref="BasicCredentials"/>), proxy'nin
/// anahtarı yok, <c>client_id</c> ya da secret uymuyor ya da istekte başka bir <c>client_id</c> bağlı → 401
/// <c>ERR-402</c>. İki ret aynı <c>WWW-Authenticate: Basic realm="proxy-key", charset="UTF-8"</c>'yi taşır. Başarıda
/// anahtarın <c>client_id</c>'si isteğe bağlanır (<see cref="PolicyRequestIdentity.TryBindProxyKey"/>) ve istek sürer.
/// </summary>
/// <remarks>
/// Tüketici bağlanmaz ve yöntem yazılmaz (K-034 (h), K-031 (j) mtls emsali): proxy key tüketici kimliği yerine geçmez
/// (spec §6.2) ve VE kuralında api-key ya da mtls ile birleşir; yalnız <c>client_id</c> bağlanır (K-034 (d) notu). Kimlik
/// kümesi beklenmez (503 kuralı yoktur). Ret loglanmaz. Karşılaştırma SPI'nin <see cref="PolicyProxyKey.Matches"/>'iyle
/// aynı Core kuralıdır (<see cref="CredentialFormats.MatchesHash"/>, sabit zamanlı; 7M-2): yerleşik politika kuralı
/// doğrudan çağırır ve secret için dize ayırmaz.
/// </remarks>
internal sealed class ProxyKeyPolicy : IPolicy
{
    private static readonly KeyValuePair<string, string>[] Challenge =
        [new("WWW-Authenticate", "Basic realm=\"" + ProxyKeySettings.PolicyType + "\", charset=\"UTF-8\"")];

    // Anahtarsız proxy'de de özet hesaplanır: biçim dışı (boş) özet hiçbir secret'la eşleşmez (fail-closed).
    private static readonly PolicyProxyKey NoKey = new() { ClientId = string.Empty, SecretHash = string.Empty };

    private readonly PolicyProxyKey _key;
    private readonly bool _stripCredential;

    /// <param name="key">Proxy'nin anahtarı; yoksa null ve her kimlik bilgisi reddedilir.</param>
    internal ProxyKeyPolicy(PolicyProxyKey? key, bool stripCredential)
    {
        _key = key ?? NoKey;
        _stripCredential = stripCredential;
    }

    /// <summary><c>Authorization</c> yok ya da şeması <c>Basic</c> değil: 401 <c>ERR-401</c>.</summary>
    internal static PolicyOutcome Missing { get; } = PolicyOutcome.Reject(GatewayErrors.AuthenticationRequired, Challenge);

    /// <summary>Kimlik bilgisi okunamadı ya da proxy'nin anahtarına uymuyor: 401 <c>ERR-402</c>.</summary>
    internal static PolicyOutcome Invalid { get; } = PolicyOutcome.Reject(GatewayErrors.InvalidCredentials, Challenge);

    public ValueTask<PolicyOutcome> OnRequestAsync(PolicyContext context, CancellationToken cancellationToken)
    {
        var httpContext = context.HttpContext;
        var result = BasicCredentials.Authenticate(httpContext.Request, this,
            static (policy, clientId, secret) => policy.Matches(clientId, secret));

        // Valid yalnız gerçek bir anahtarla döner: NoKey'in özeti hiçbir secret'la eşleşmez.
        return new(result switch
        {
            BasicResult.Valid when PolicyRequestIdentity.TryBindProxyKey(httpContext, _key.ClientId) =>
                PolicyOutcome.Continue,
            BasicResult.Missing => Missing,
            _ => Invalid,
        });
    }

    // Upstream denemesi başına çağrılır; silme idempotenttir.
    public ValueTask OnBackendRequestAsync(PolicyContext context, HttpRequestHeaders headers,
        CancellationToken cancellationToken)
    {
        if (_stripCredential && headers.NonValidated.Contains("Authorization"))
        {
            headers.Remove("Authorization");
        }

        return ValueTask.CompletedTask;
    }

    // PolicyProxyKey.Matches'in kuralı span'le: özet client_id uymasa da hesaplanır, client_id gizli değildir ve ordinal
    // karşılaştırılır. Secret kopyalanmaz (7M-2); istek başlığı onu yine base64 olarak yönetilen yığında taşır.
    private bool Matches(ReadOnlySpan<char> clientId, ReadOnlySpan<char> secret)
    {
        var secretMatches = CredentialFormats.MatchesHash(secret, _key.SecretHash);
        return secretMatches & clientId.Equals(_key.ClientId, StringComparison.Ordinal);
    }
}
