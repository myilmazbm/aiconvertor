using System.Buffers;
using System.Net.Http.Headers;
using System.Text.Json;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Errors;
using AiConvertor.Core.Sync;
using AiConvertor.Identity;
using AiConvertor.Policies.Configuration;
using AiConvertor.Spi.Policies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace AiConvertor.Policies.Authentication;

/// <summary>
/// <c>basic-auth</c>: isteği <c>Authorization: Basic</c> ile, kullanıcı adı tüketici id'si olarak, Worker'ın etkin kimlik
/// dizinine göre doğrular (FR-4.1, RFC 7617; docs/politikalar.md "basic-auth"). Yapılandırma secret taşımaz.
/// </summary>
/// <remarks>Kurucu kuralı <see cref="ApiKeyPolicyFactory"/>'dekiyle aynıdır.</remarks>
internal sealed class BasicAuthPolicyFactory(IServiceProvider services) : IPolicyFactory
{
    internal const string DefaultRealm = "aiconvertor";
    internal const int MaxRealmLength = 64;
    internal const string RealmMessage =
        "Value must be 1 to 64 printable ASCII characters without quotes or backslashes.";

    // U+0020–U+007E; '"' ve '\' yok: realm tırnaklı dizedir ve kaçış gerektirmesin.
    private static readonly SearchValues<char> RealmChars = SearchValues.Create(
        " !#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwxyz{|}~");

    public string Type => "basic-auth";

    public PolicyCategory Category => PolicyCategory.Security;

    public PolicyBodyAccess BodyAccess => PolicyBodyAccess.None;

    public IReadOnlyList<ConfigError> Validate(JsonElement config, string configPath) =>
        Read(config, configPath, out _, out _).Errors;

    public IPolicy Create(JsonElement config, PolicyCreateContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return Read(config, "$", out var realm, out var strip).HasErrors
            ? throw new InvalidOperationException("Policy config is invalid.")
            : new BasicAuthPolicy(services.GetRequiredService<IdentitySetActivator>(),
                ApiKeyPolicyFactory.RequireEnvironment(context), realm!, strip);
    }

    internal static ValueIssue? CheckRealm(string realm) =>
        realm.Length is 0 or > MaxRealmLength || realm.AsSpan().ContainsAnyExcept(RealmChars)
            ? new ValueIssue(ConfigErrorCodes.InvalidValue, RealmMessage)
            : null;

    private static PolicyConfigReader Read(JsonElement config, string path, out string? realm, out bool strip)
    {
        var reader = new PolicyConfigReader();
        realm = null;
        strip = true;
        if (!reader.BeginObject(config, path, ["realm", "strip_credential"]))
        {
            return reader;
        }

        realm = reader.ReadString(config, path, "realm", DefaultRealm, CheckRealm);
        strip = reader.ReadBoolean(config, path, "strip_credential", defaultValue: true);
        return reader;
    }
}

/// <summary>
/// Karar sırası: hazır dizin yok (<see cref="IdentitySetActivator.ReadyIndex"/>) → 503 <c>ERR-501</c>;
/// <c>Authorization</c> yok ya da şeması <c>Basic</c> değil →
/// 401 <c>ERR-401</c>; birden çok <c>Authorization</c> satırı, 1 024 karakteri aşan, base64 ya da UTF-8 olmayan,
/// <c>:</c> içermeyen değer, yanlış tüketici ya da parola, istekte bağlı başka tüketici → 401 <c>ERR-402</c>. İki 401 de
/// <c>WWW-Authenticate: Basic realm="…", charset="UTF-8"</c> taşır. Ayrıştırma <see cref="BasicCredentials"/>'tadır.
/// Başarıda tüketici, kimlik bilgisi ve <c>basic</c> yöntemi isteğe bağlanır.
/// </summary>
internal sealed class BasicAuthPolicy : IPolicy
{
    private readonly IdentitySetActivator _activator;
    private readonly string _environment;
    private readonly bool _stripCredential;
    private readonly PolicyOutcome _missing;
    private readonly PolicyOutcome _invalid;

    /// <param name="environment">Politikanın derlendiği snapshot'ın ortamı.</param>
    public BasicAuthPolicy(IdentitySetActivator activator, string environment, string realm, bool stripCredential)
    {
        _activator = activator;
        _environment = environment;
        _stripCredential = stripCredential;

        // Ret sonuçları kurulumda bir kez hazırlanır; istek yolunda başlık metni üretilmez.
        KeyValuePair<string, string>[] challenge =
            [new("WWW-Authenticate", string.Concat("Basic realm=\"", realm, "\", charset=\"UTF-8\""))];
        _missing = PolicyOutcome.Reject(GatewayErrors.AuthenticationRequired, challenge);
        _invalid = PolicyOutcome.Reject(GatewayErrors.InvalidCredentials, challenge);
    }

    public ValueTask<PolicyOutcome> OnRequestAsync(PolicyContext context, CancellationToken cancellationToken) =>
        new(Authenticate(context.HttpContext));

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

    private PolicyOutcome Authenticate(HttpContext httpContext)
    {
        // Dizin bir kez okunur; doğrulama aynı dizinle yapılır.
        if (_activator.ReadyIndex(_environment) is not { } index)
        {
            return IdentityNotReady.Outcome;
        }

        var result = BasicCredentials.Authenticate(httpContext.Request, (Index: index, Context: httpContext),
            static (state, userId, password) => Verify(state.Index, state.Context, userId, password));
        return result switch
        {
            BasicResult.Valid => PolicyOutcome.Continue,
            BasicResult.Missing => _missing,
            _ => _invalid,
        };
    }

    // Kullanıcı kimliği tüketici id'sidir.
    private static bool Verify(IdentityIndex index, HttpContext httpContext, ReadOnlySpan<char> userId,
        ReadOnlySpan<char> password)
    {
        var match = index.AuthenticateBasic(userId.ToString(), password);
        return match is not null && AuthenticatedConsumer.TrySet(httpContext, match.ConsumerId, match.CredentialId,
            IdentitySetRules.BasicCredential);
    }
}
