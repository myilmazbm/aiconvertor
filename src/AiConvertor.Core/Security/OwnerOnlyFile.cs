using System.Runtime.Versioning;
using AiConvertor.Core.Platform;
using Microsoft.Win32.SafeHandles;

namespace AiConvertor.Core.Security;

/// <summary>
/// "Yalnız sahibine açık dosya" kuralının tek yardımcısı (K-031 (l), M5c kabulü). Unix'te grup ya da diğerleri için
/// herhangi bir izin biti (okuma, yazma, çalıştırma) olan dosya reddedilir; yeni secret dosyası 0600 ile oluşturulur.
/// Linux'ta dosyanın sahibi de denetlenir: sahip etkin kullanıcı (euid) ya da root (0) olmalıdır (sahip kuralı,
/// 6cG-5). Windows'ta denetim yapılmaz.
/// </summary>
public static class OwnerOnlyFile
{
    /// <summary>Grup ve diğerlerinin okuma, yazma ve çalıştırma bitleri.</summary>
    public const UnixFileMode GroupOrOther =
        UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
        | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    // Root her dosyayı zaten değiştirebilir; root sahipli dosya güvenilirdir.
    private const uint RootUser = 0;

    /// <summary>Modda grup ya da diğerleri için bir izin biti varsa true.</summary>
    public static bool HasGroupOrOtherAccess(UnixFileMode mode) => (mode & GroupOrOther) != 0;

    /// <summary>
    /// Açık dosya yalnız sahibine açıksa true: grup ve diğerleri için izin biti yoktur; Linux'ta ayrıca sahip etkin
    /// kullanıcı ya da root'tur. Öteki Unix'lerde yalnız mod denetlenir. Mod ve sahip tanıtıcıdan okunur: yol üzerinden
    /// ikinci bir okuma yoktur, okuma ile denetim arasında dosya değiştirilemez. Sahip okunamazsa false döner.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="handle"/> null.</exception>
    [UnsupportedOSPlatform("windows")]
    public static bool IsOwnerOnly(SafeFileHandle handle)
    {
        ArgumentNullException.ThrowIfNull(handle);
        return OperatingSystem.IsLinux()
            ? IsOwnerOnly(handle, UnixNative.GetEffectiveUserId())
            : !HasGroupOrOtherAccess(File.GetUnixFileMode(handle));
    }

    /// <summary>
    /// Yalnız sahip kuralı: Linux'ta açık dosyanın sahibi etkin kullanıcı ya da root ise true; sahip okunamazsa false.
    /// Mod denetlenmez. Linux dışındaki Unix'lerde true döner.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="handle"/> null.</exception>
    [UnsupportedOSPlatform("windows")]
    public static bool HasTrustedOwner(SafeFileHandle handle)
    {
        ArgumentNullException.ThrowIfNull(handle);
        return !OperatingSystem.IsLinux() || HasTrustedOwner(handle, UnixNative.GetEffectiveUserId());
    }

    /// <summary>
    /// Yeni dosya seçenekleri: <see cref="FileMode.CreateNew"/>, <see cref="FileAccess.Write"/>, <see cref="FileShare.None"/>;
    /// Unix'te mod 0600'dür (umask yalnız daraltabilir).
    /// </summary>
    public static FileStreamOptions CreateNewOptions()
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        return options;
    }

    /// <summary><see cref="IsOwnerOnly(SafeFileHandle)"/>'in Linux kuralı; etkin kullanıcı verilir.</summary>
    [SupportedOSPlatform("linux")]
    internal static bool IsOwnerOnly(SafeFileHandle handle, uint effectiveUser)
    {
        ArgumentNullException.ThrowIfNull(handle);
        return IsOwnerOnly(File.GetUnixFileMode(handle), ReadOwner(handle), effectiveUser);
    }

    /// <summary><see cref="HasTrustedOwner(SafeFileHandle)"/>'in Linux kuralı; etkin kullanıcı verilir.</summary>
    [SupportedOSPlatform("linux")]
    internal static bool HasTrustedOwner(SafeFileHandle handle, uint effectiveUser)
    {
        ArgumentNullException.ThrowIfNull(handle);
        return IsTrustedOwner(ReadOwner(handle), effectiveUser);
    }

    /// <summary>Mod kuralı ve sahip kuralı birlikte: grup ve diğerlerine bit yok ve sahip güvenilir.</summary>
    internal static bool IsOwnerOnly(UnixFileMode mode, uint? owner, uint effectiveUser) =>
        !HasGroupOrOtherAccess(mode) && IsTrustedOwner(owner, effectiveUser);

    /// <summary>
    /// Sahip kuralı: sahip etkin kullanıcıya eşitse ya da root ise true. Sahip bilinmiyorsa (null) false (fail-closed).
    /// Süreç root iken başka kullanıcıya ait dosya güvenilmez.
    /// </summary>
    internal static bool IsTrustedOwner(uint? owner, uint effectiveUser) =>
        owner is { } value && (value == effectiveUser || value == RootUser);

    [SupportedOSPlatform("linux")]
    private static uint? ReadOwner(SafeFileHandle handle) =>
        UnixNative.TryGetOwner(handle, out var owner) ? owner : null;
}
