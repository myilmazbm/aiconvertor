using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace AiConvertor.Agent.State;

/// <summary>
/// Linux'ta dizin girdilerini diske indirir (<c>fsync</c>). Rename yeni dizin girdisini yalnız belleğe yazar; üst dizin
/// fsync edilmezse rename'den hemen sonraki bir güç kesintisinde eski dosya geri gelebilir. .NET'te dizin tanıtıcısı
/// açan bir API olmadığından libc doğrudan çağrılır; Agent'ın tek yerel çağrı yüzeyi bu sınıftır (mimari test).
/// </summary>
internal static class DirectorySync
{
    // O_DIRECTORY kullanılmaz: değeri mimariye göre değişir. O_RDONLY ve O_CLOEXEC x86_64 ve aarch64'te aynıdır.
    private const int OpenReadOnly = 0;
    private const int OpenCloseOnExec = 0x80000;

    private const int InvalidArgument = 22;
    private const int ReadOnlyFileSystem = 30;

    /// <summary><paramref name="directory"/>'yi açar, fsync eder ve kapatır.</summary>
    /// <exception cref="IOException">Dizin açılamadı ya da yok sayılmayan bir fsync hatası oluştu.</exception>
    [SupportedOSPlatform("linux")]
    internal static void Fsync(string directory)
    {
        ArgumentException.ThrowIfNullOrEmpty(directory);
        var fd = open(directory, OpenReadOnly | OpenCloseOnExec);
        if (fd < 0)
        {
            throw new IOException(string.Create(CultureInfo.InvariantCulture,
                $"Directory '{directory}' could not be opened for fsync (errno {Marshal.GetLastPInvokeError()})."));
        }

        try
        {
            if (fsync(fd) != 0)
            {
                var errno = Marshal.GetLastPInvokeError();
                if (!IsIgnorableFsyncError(errno))
                {
                    throw new IOException(string.Create(CultureInfo.InvariantCulture,
                        $"Directory '{directory}' could not be synchronized (errno {errno})."));
                }
            }
        }
        finally
        {
            // Dizin salt okunur açıldı; kapatma hatası veri kaybı anlamına gelmez.
            _ = close(fd);
        }
    }

    /// <summary>
    /// Dizin fsync'ini desteklemeyen dosya sistemlerinin döndürdüğü kodlar: EINVAL (22) ve EROFS (30). Bu durumda
    /// dosya sisteminin sunabileceği bir dayanıklılık yoktur; yazım başarılı sayılır.
    /// </summary>
    internal static bool IsIgnorableFsyncError(int errno) => errno is InvalidArgument or ReadOnlyFileSystem;

    // Adlar libc giriş noktalarıdır.
    [SupportedOSPlatform("linux")]
    [DllImport("libc", SetLastError = true)]
    private static extern int open([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags);

    [SupportedOSPlatform("linux")]
    [DllImport("libc", SetLastError = true)]
    private static extern int fsync(int fd);

    [SupportedOSPlatform("linux")]
    [DllImport("libc", SetLastError = true)]
    private static extern int close(int fd);
}
