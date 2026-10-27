using System.Collections.Frozen;
using System.Collections.ObjectModel;
using System.Globalization;

namespace AiConvertor.Identity.Tokens;

/// <summary>
/// Dış kimlik sağlayıcısının token'ını doğrulama sonucu (docs/kimlik.md "Dış kimlik sağlayıcısının token'ları"). Geçerli
/// token'da claim'ler doludur; geçersizde yalnız <see cref="Failure"/> doludur, öteki alanlar null'dır.
/// </summary>
/// <param name="Failure">Ret nedeni; geçerli token'da <see cref="ExternalTokenFailure.None"/>. Yalnız tanılama içindir, istemciye yansımaz.</param>
/// <param name="Subject"><c>sub</c> claim'i.</param>
/// <param name="ClientId"><c>client_id</c> claim'i, yoksa <c>azp</c>.</param>
/// <param name="KeyId">İmzayı doğrulayan anahtarın <c>kid</c>'i.</param>
/// <param name="Issuer"><c>iss</c> claim'i.</param>
/// <param name="ExpiresAt"><c>exp</c> claim'i.</param>
public sealed record ExternalTokenResult(
    ExternalTokenFailure Failure,
    string? Subject,
    string? ClientId,
    string? KeyId,
    string? Issuer,
    DateTimeOffset? ExpiresAt)
{
    /// <summary>Token geçerli mi.</summary>
    public bool IsValid => Failure is ExternalTokenFailure.None;

    /// <summary>
    /// Neden, <c>kid</c>, yayıncı ve bitiş anı. Token'ı içermez; <c>sub</c> ve <c>client_id</c> kişisel veri olabileceği
    /// için kazara loga düşmesin diye yazılmaz.
    /// </summary>
    public override string ToString() => string.Create(
        CultureInfo.InvariantCulture,
        $"ExternalTokenResult {{ IsValid = {IsValid}, Failure = {Failure}, KeyId = {KeyId}, Issuer = {Issuer}, ExpiresAt = {ExpiresAt:O} }}");
}

/// <summary>Dış token'ın ret nedeni (docs/kimlik.md "Dış token ret nedenleri").</summary>
public enum ExternalTokenFailure
{
    /// <summary>Token geçerli.</summary>
    None,

    /// <summary>Biçim dışı: ön denetim, başlık ya da gövde kuralı ihlali; <c>kid</c>, <c>exp</c> yok; <c>crit</c> var; <c>typ</c> uymuyor.</summary>
    Malformed,

    /// <summary><c>kid</c> anahtar kümesinde yok.</summary>
    UnknownKid,

    /// <summary>İmza geçersiz ya da yok.</summary>
    InvalidSignature,

    /// <summary><c>now ≥ exp + kayma</c>.</summary>
    Expired,

    /// <summary><c>now &lt; nbf − kayma</c>.</summary>
    NotYetValid,

    /// <summary><c>iss</c> kurallardaki yayıncı değil.</summary>
    InvalidIssuer,

    /// <summary><c>aud</c> kurallardaki kitlelerden hiçbirini içermiyor.</summary>
    InvalidAudience,

    /// <summary><c>alg</c> kurallarda yok (<c>none</c> ve HS* daima) ya da seçilen anahtarın türüne uymuyor.</summary>
    AlgorithmNotAllowed,

    /// <summary><c>sub</c> yok ya da 1–256 karakter değil.</summary>
    MissingSubject,
}

/// <summary>
/// Dış token doğrulama kuralları: yayıncı, kabul edilen hedef kitleler, algoritmalar ve saat kayması. Değerler kurucuda
/// denetlenir ve arama yapıları bir kez kurulur; istek başına kurulmaz.
/// </summary>
public sealed class ExternalTokenRules
{
    internal const int MaxIssuerLength = 1024;
    internal const int MaxAudiences = 16;
    internal const int MaxAudienceLength = 1024;
    internal const int MaxClockSkewSeconds = 300;

    private readonly FrozenSet<string> _audiences;
    private readonly FrozenSet<string> _algorithms;

    /// <summary>Kuralları kurar.</summary>
    /// <param name="issuer"><c>iss</c>'in ordinal eşit olması gereken değer: 1–1024 karakter; denetim karakteri
    /// (U+0000–U+001F, U+007F) yok.</param>
    /// <param name="audiences">Kabul edilen <c>aud</c> değerleri: 1–16 öğe, her biri 1–1024 karakter.</param>
    /// <param name="algorithms"><see cref="ExternalTokens.SupportedAlgorithms"/>'ın boş olmayan, yinelenmeyen alt kümesi.</param>
    /// <param name="clockSkew"><c>exp</c>'ten sonra ve <c>nbf</c>'den önce kabul edilen süre: 0–300 sn.</param>
    /// <exception cref="ArgumentException">Bir değer kural dışı.</exception>
    public ExternalTokenRules(string issuer, IReadOnlyList<string> audiences, IReadOnlyList<string> algorithms, TimeSpan clockSkew)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        ArgumentNullException.ThrowIfNull(audiences);
        ArgumentNullException.ThrowIfNull(algorithms);

        // Denetim kopya üzerindedir: çağıranın listesi sonradan değişse de kurallar değişmez.
        string[] audienceCopy = [.. audiences];
        string[] algorithmCopy = [.. algorithms];
        if (issuer.Length is 0 or > MaxIssuerLength)
        {
            throw new ArgumentException("The issuer must be 1-1024 characters.", nameof(issuer));
        }

        // Tüketici id'si issuer ‖ 0x00'dan türer (K-031 (j)): NUL'lu issuer iki farklı (issuer, sub) çiftini aynı id'ye
        // eşleyebilir. Policies'in issuer config kuralı aynıdır.
        if (issuer.AsSpan().ContainsAnyInRange('\u0000', '\u001F') || issuer.Contains('\u007F', StringComparison.Ordinal))
        {
            throw new ArgumentException("The issuer must not contain control characters.", nameof(issuer));
        }

        if (audienceCopy.Length is 0 or > MaxAudiences || audienceCopy.Any(a => a is not { Length: > 0 and <= MaxAudienceLength }))
        {
            throw new ArgumentException("The audiences must be 1-16 values of 1-1024 characters.", nameof(audiences));
        }

        if (algorithmCopy.Length == 0
            || algorithmCopy.Any(a => a is null || !ExternalTokens.IsSupported(a))
            || algorithmCopy.Distinct(StringComparer.Ordinal).Count() != algorithmCopy.Length)
        {
            throw new ArgumentException(
                "The algorithms must be a non-empty subset of the supported algorithms without duplicates.", nameof(algorithms));
        }

        if (clockSkew < TimeSpan.Zero || clockSkew > TimeSpan.FromSeconds(MaxClockSkewSeconds))
        {
            throw new ArgumentException("The clock skew must be 0-300 seconds.", nameof(clockSkew));
        }

        Issuer = issuer;
        Audiences = Array.AsReadOnly(audienceCopy);
        Algorithms = Array.AsReadOnly(algorithmCopy);
        ClockSkew = clockSkew;
        _audiences = audienceCopy.ToFrozenSet(StringComparer.Ordinal);
        _algorithms = algorithmCopy.ToFrozenSet(StringComparer.Ordinal);
    }

    /// <summary><c>iss</c>'in ordinal eşit olması gereken değer.</summary>
    public string Issuer { get; }

    /// <summary>Kabul edilen <c>aud</c> değerleri.</summary>
    public IReadOnlyList<string> Audiences { get; }

    /// <summary>Kabul edilen <c>alg</c> değerleri.</summary>
    public IReadOnlyList<string> Algorithms { get; }

    /// <summary>Saat kayması toleransı.</summary>
    public TimeSpan ClockSkew { get; }

    internal bool AllowsAlgorithm(string algorithm) => _algorithms.Contains(algorithm);

    internal bool AllowsAudience(string audience) => _audiences.Contains(audience);
}
