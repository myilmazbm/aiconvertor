namespace AiConvertor.Core.Sync;

/// <summary>
/// Kimlik kümesi etkinleştirme portu: Policies uygular, Agent kullanır, Host bağlar. Agent kümeyi Policies'e başvurmadan
/// etkinleştirir.
/// </summary>
/// <remarks>
/// Sözleşme:
/// <list type="bullet">
/// <item><see cref="Activate"/> senkrondur ve iş parçacığı güvenlidir.</item>
/// <item>Null argüman dışında istisna fırlatmaz: geçersiz küme <see cref="IdentityActivationStatus.Rejected"/> ve
/// <see cref="IdentitySetRejectCodes"/>'tan bir kodla döner; etkin küme değişmez.</item>
/// <item>Etkin (ortam, nesil) çifti kümeninkiyle aynıysa sonuç <see cref="IdentityActivationStatus.Unchanged"/>'dır.</item>
/// <item><see cref="SyncProtocol.MaxIdentitySetBytes"/>'ı aşan girdi <see cref="IdentitySetRejectCodes.TooLarge"/> ile
/// reddedilir.</item>
/// </list>
/// </remarks>
public interface IIdentityActivator
{
    /// <summary>
    /// Etkin (ortam, nesil) çifti; henüz etkinleştirme yoksa null. Uygulayıcı bunu tek okumayla döner; varsayılan
    /// uygulama yoktur, çünkü ayrı okunan iki alan araya giren bir takasta yırtık bir çift verirdi.
    /// </summary>
    IdentitySetIdentity? Active { get; }

    /// <summary>Kimlik kümesini doğrular, derler ve atomik olarak etkinleştirir.</summary>
    /// <param name="environment">Kümenin bildirilen ortamı.</param>
    /// <param name="generation">Kümenin bildirilen nesli.</param>
    /// <param name="identitySetJson">Açılmış kimlik kümesi JSON'u (UTF-8).</param>
    /// <exception cref="ArgumentNullException"><paramref name="environment"/> null.</exception>
    IdentityActivation Activate(string environment, long generation, ReadOnlySpan<byte> identitySetJson);
}

/// <summary>Etkin kimlik kümesinin kimliği: ortam ve nesil.</summary>
/// <param name="Environment">Ortam.</param>
/// <param name="Generation">Kimlik nesli.</param>
public sealed record IdentitySetIdentity(string Environment, long Generation);

/// <summary>Kimlik kümesi etkinleştirmesinin sonucu.</summary>
public enum IdentityActivationStatus
{
    /// <summary>Küme etkinleşti.</summary>
    Applied = 0,

    /// <summary>Aynı (ortam, nesil) zaten etkindi; hiçbir şey değişmedi.</summary>
    Unchanged = 1,

    /// <summary>Küme reddedildi; etkin küme değişmedi.</summary>
    Rejected = 2,
}

/// <summary>Bir kimlik kümesi etkinleştirme çağrısının sonucu.</summary>
/// <param name="Status">Sonuç.</param>
/// <param name="Environment">Kümenin bildirilen ortamı.</param>
/// <param name="Generation">Kümenin bildirilen nesli.</param>
/// <param name="Code">Ret kodu (<see cref="IdentitySetRejectCodes"/>); yalnız
/// <see cref="IdentityActivationStatus.Rejected"/>'ta doludur.</param>
public sealed record IdentityActivation(IdentityActivationStatus Status, string Environment, long Generation, string? Code);

/// <summary>
/// Kimlik kümesinin ret kodları. Agent bunları rapordaki <c>rejected_identity_code</c> alanına yazar.
/// </summary>
public static class IdentitySetRejectCodes
{
    /// <summary>Küme okunamadı ya da kimlik kümesi kurallarına uymuyor.</summary>
    public const string Invalid = "identity_set_invalid";

    /// <summary>Kümenin ortamı ya da nesli bildirilen değer değil.</summary>
    public const string Mismatch = "identity_set_mismatch";

    /// <summary>Açılmış küme <see cref="SyncProtocol.MaxIdentitySetBytes"/>'ı aşıyor.</summary>
    public const string TooLarge = "identity_set_too_large";

    /// <summary>Tüm kodlar.</summary>
    public static IReadOnlyList<string> All { get; } = [Invalid, Mismatch, TooLarge];
}
