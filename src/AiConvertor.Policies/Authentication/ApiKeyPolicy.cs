using System.Net.Http.Headers;
using System.Text.Json;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Errors;
using AiConvertor.Core.Sync;
using AiConvertor.Policies.Configuration;
using AiConvertor.Policies.Transformation;
using AiConvertor.Spi.Policies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace AiConvertor.Policies.Authentication;

/// <summary>
/// <c>api-key</c>: isteği yapılandırılan başlıktaki API anahtarıyla, Worker'ın etkin kimlik dizinine göre doğrular
/// (FR-4.1; docs/politikalar.md "api-key"). Yapılandırma secret taşımaz.
/// </summary>
/// <remarks>
/// Kurucu yalnız her host'ta bulunan <see cref="IServiceProvider"/>'ı alır; etkinleştirici <see cref="Create"/>'te
/// çözülür. Böylece kontrol düzlemindeki deploy doğrulaması çalışma servisi gerektirmez. Ortam
/// <see cref="PolicyCreateContext.Environment"/>'tan kurulumda alınır (<see cref="RequireEnvironment"/>).
/// </remarks>
internal sealed class ApiKeyPolicyFactory(IServiceProvider services) : IPolicyFactory
{
    internal const string DefaultHeader = "X-API-Key";
    internal const int MaxHeaderLength = 64;
    internal const string HeaderLengthMessage = "Value must be 1 to 64 characters.";

    public string Type => "api-key";

    public PolicyCategory Category => PolicyCategory.Security;

    public PolicyBodyAccess BodyAccess => PolicyBodyAccess.None;

    public IReadOnlyList<ConfigError> Validate(JsonElement config, string configPath) =>
        Read(config, configPath, out _, out _).Errors;

    public IPolicy Create(JsonElement config, PolicyCreateContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return Read(config, "$", out var header, out var strip).HasErrors
            ? throw new InvalidOperationException("Policy config is invalid.")
            : new ApiKeyPolicy(services.GetRequiredService<IdentitySetActivator>(), RequireEnvironment(context), header!,
                strip);
    }

    /// <summary>
    /// Kimlik kümesine dayanan fabrikaların (api-key, basic-auth, yerel jwt) ortam kuralı (K-031 (b) 6cM2-1 notu):
    /// <see cref="PolicyCreateContext.Environment"/> null ya da boşsa <see cref="InvalidOperationException"/> fırlatır
    /// ve snapshot <c>snapshot_compile_failed</c> alır (fail-closed). Gateway alanı her derlemede doldurur.
    /// </summary>
    internal static string RequireEnvironment(PolicyCreateContext context) =>
        string.IsNullOrEmpty(context.Environment)
            ? throw new InvalidOperationException("The policy context has no environment.")
            : context.Environment;

    /// <summary>Önce uzunluk, sonra header-transform'un ad ve yasak ad kuralı.</summary>
    internal static ValueIssue? CheckHeader(string name) =>
        name.Length is 0 or > MaxHeaderLength
            ? new ValueIssue(ConfigErrorCodes.InvalidValue, HeaderLengthMessage)
            : HeaderTransformPolicyFactory.CheckName(name);

    private static PolicyConfigReader Read(JsonElement config, string path, out string? header, out bool strip)
    {
        var reader = new PolicyConfigReader();
        header = null;
        strip = true;
        if (!reader.BeginObject(config, path, ["header", "strip_credential"]))
        {
            return reader;
        }

        header = reader.ReadString(config, path, "header", DefaultHeader, CheckHeader);
        strip = reader.ReadBoolean(config, path, "strip_credential", defaultValue: true);
        return reader;
    }
}

/// <summary>
/// Karar sırası: hazır dizin yok (<see cref="IdentitySetActivator.ReadyIndex"/>: küme etkinleşmemiş ya da ortamı
/// politikanın derlendiği snapshot'ınki değil) → 503 <c>ERR-501</c>; başlık yok ya da boş → 401 <c>ERR-401</c>; birden
/// çok değer, doğrulanamayan anahtar ya da istekte bağlı başka tüketici → 401 <c>ERR-402</c>. Retler
/// <c>WWW-Authenticate</c> taşımaz. Başarıda tüketici, kimlik bilgisi ve <c>api_key</c> yöntemi isteğe bağlanır.
/// </summary>
/// <param name="environment">Politikanın derlendiği snapshot'ın ortamı.</param>
internal sealed class ApiKeyPolicy(IdentitySetActivator activator, string environment, string header, bool stripCredential)
    : IPolicy
{
    private static readonly PolicyOutcome Missing = PolicyOutcome.Reject(GatewayErrors.AuthenticationRequired);
    private static readonly PolicyOutcome Invalid = PolicyOutcome.Reject(GatewayErrors.InvalidCredentials);

    public ValueTask<PolicyOutcome> OnRequestAsync(PolicyContext context, CancellationToken cancellationToken) =>
        new(Authenticate(context.HttpContext));

    // Upstream denemesi başına çağrılır; silme idempotenttir.
    public ValueTask OnBackendRequestAsync(PolicyContext context, HttpRequestHeaders headers,
        CancellationToken cancellationToken)
    {
        if (stripCredential && headers.NonValidated.Contains(header))
        {
            headers.Remove(header);
        }

        return ValueTask.CompletedTask;
    }

    private PolicyOutcome Authenticate(HttpContext httpContext)
    {
        // Dizin bir kez okunur; doğrulama aynı dizinle yapılır.
        if (activator.ReadyIndex(environment) is not { } index)
        {
            return IdentityNotReady.Outcome;
        }

        var values = httpContext.Request.Headers[header];
        if (values.Count == 0 || (values.Count == 1 && string.IsNullOrEmpty(values[0])))
        {
            return Missing;
        }

        // Birden çok başlık satırında hangisinin doğrulandığı belirsizdir; fail-closed reddedilir.
        if (values.Count > 1)
        {
            return Invalid;
        }

        var match = index.AuthenticateApiKey(values[0]);
        return match is not null && AuthenticatedConsumer.TrySet(httpContext, match.ConsumerId, match.CredentialId,
            IdentitySetRules.ApiKeyCredential)
            ? PolicyOutcome.Continue
            : Invalid;
    }
}
