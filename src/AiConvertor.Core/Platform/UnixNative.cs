using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace AiConvertor.Core.Platform;

/// <summary>
/// Core'un Linux yerel çağrıları (K-013 2026-10-26 notu): dosya sahibi (<c>statx</c>), etkin kullanıcı
/// (<c>geteuid</c>) ve sistemin yerel saat ofseti (<c>tzset</c>, <c>localtime_r</c>). .NET bu üç bilgiyi sunmaz.
/// Core'un tek yerel çağrı yüzeyi bu sınıftır (Architecture.Tests <c>NativeInteropUsageTests</c>).
/// </summary>
internal static class UnixNative
{
    // AT_EMPTY_PATH: boş yol, dirfd'nin gösterdiği dosyanın kendisidir; açık tanıtıcıdan okunur, yol yeniden çözülmez.
    private const int AtEmptyPath = 0x1000;

    // STATX_UID: istenen alan yalnız sahip kimliğidir.
    private const uint StatxUid = 0x8;

    // struct statx mimariden bağımsızdır (fstat'ın struct stat'ı değildir): 256 bayt, stx_mask 0., stx_uid 20. bayt.
    private const int StatxSize = 256;
    private const int StatxMaskOffset = 0;
    private const int StatxUidOffset = 20;

    // LP64 struct tm: 9 int (36 bayt), 4 bayt dolgu, long tm_gmtoff (40. bayt), const char* tm_zone; toplam 56 bayt.
    private const int TmSize = 56;
    private const int TmGmtOffOffset = 40;

    /// <summary>
    /// Açık dosyanın sahibini (uid) okur. Çağrı hata dönerse, çekirdek sahibi bildirmezse (<c>stx_mask</c>'ta
    /// <c>STATX_UID</c> yok) ya da libc <c>statx</c>'i sunmazsa false döner; çağıran dosyayı reddeder (fail-closed).
    /// false dönüşte <paramref name="owner"/> 0'dır ve root'un kimliğiyle aynıdır: değer yalnız true dönüşte kullanılır.
    /// Sahip kuralı başarısızlığı "sahip bilinmiyor" olarak ayırır (<c>OwnerOnlyFile.ReadOwner</c> null döner).
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="handle"/> null.</exception>
    [SupportedOSPlatform("linux")]
    internal static bool TryGetOwner(SafeFileHandle handle, out uint owner)
    {
        ArgumentNullException.ThrowIfNull(handle);
        owner = 0;
        var buffer = new byte[StatxSize];
        var added = false;
        try
        {
            // Tanıtıcı çağrı boyunca kapanamaz: kapanıp aynı numarayla başka bir dosya açılsaydı onun sahibi okunurdu.
            handle.DangerousAddRef(ref added);
            var descriptor = (int)handle.DangerousGetHandle();
            if (statx(descriptor, string.Empty, AtEmptyPath, StatxUid, buffer) != 0)
            {
                return false;
            }
        }
        catch (EntryPointNotFoundException)
        {
            // statx glibc 2.28'den önce yoktur.
            return false;
        }
        finally
        {
            if (added)
            {
                handle.DangerousRelease();
            }
        }

        if ((MemoryMarshal.Read<uint>(buffer.AsSpan(StatxMaskOffset)) & StatxUid) == 0)
        {
            return false;
        }

        owner = MemoryMarshal.Read<uint>(buffer.AsSpan(StatxUidOffset));
        return true;
    }

    /// <summary>Sürecin etkin kullanıcı kimliği (euid). Çağrı başarısız olmaz.</summary>
    [SupportedOSPlatform("linux")]
    internal static uint GetEffectiveUserId() => geteuid();

    /// <summary>
    /// libc'nin <paramref name="utcNow"/> anındaki yerel saat ofseti: önce <c>tzset()</c> (TZ ve /etc/localtime yeniden
    /// okunur), sonra <c>localtime_r</c>'nin <c>tm_gmtoff</c>'u. 64 bit olmayan süreçte (<c>struct tm</c> düzeni LP64'e
    /// göredir) ya da çağrı başarısızsa false döner; istisna fırlamaz.
    /// </summary>
    [SupportedOSPlatform("linux")]
    internal static bool TryGetSystemUtcOffset(DateTimeOffset utcNow, out TimeSpan offset)
    {
        offset = TimeSpan.Zero;
        if (!Environment.Is64BitProcess)
        {
            return false;
        }

        var time = utcNow.ToUnixTimeSeconds();
        var tm = new byte[TmSize];
        try
        {
            tzset();
            if (localtime_r(ref time, tm) == IntPtr.Zero)
            {
                return false;
            }
        }
        catch (Exception ex) when (ex is EntryPointNotFoundException or DllNotFoundException)
        {
            return false;
        }

        offset = TimeSpan.FromSeconds(MemoryMarshal.Read<long>(tm.AsSpan(TmGmtOffOffset)));
        return true;
    }

    // Adlar libc giriş noktalarıdır.
    [SupportedOSPlatform("linux")]
    [DllImport("libc", SetLastError = true)]
    private static extern int statx(int dirfd, [MarshalAs(UnmanagedType.LPUTF8Str)] string pathname, int flags,
        uint mask, [Out] byte[] statxbuf);

    [SupportedOSPlatform("linux")]
    [DllImport("libc", SetLastError = true)]
    private static extern uint geteuid();

    [SupportedOSPlatform("linux")]
    [DllImport("libc", SetLastError = true)]
    private static extern void tzset();

    [SupportedOSPlatform("linux")]
    [DllImport("libc", SetLastError = true)]
    private static extern IntPtr localtime_r(ref long timep, [Out] byte[] result);
}
