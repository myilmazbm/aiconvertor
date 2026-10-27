using System.Buffers;
using System.Buffers.Text;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace AiConvertor.Core.Security;

/// <summary>
/// Test/PoC master key'ini tutan yerel dosya (docs/anahtar-yonetimi.md). İçerik, 32 baytın standart base64 yazımı
/// ve satır sonudur. Unix'te dosya yalnız sahibine açıktır (0600); bu modu uygulamayan dosya sisteminde dosya
/// oluşturulmaz. Windows'ta izin denetimi yapılmaz.
/// </summary>
public static class MasterKeyFile
{
    internal const int MaxFileSize = 1024;

    // 32 bayt, dolgulu base64'te 44 karakterdir.
    private const int EncodedKeyLength = 44;

    /// <summary>
    /// Yeni bir master key üretir ve <paramref name="path"/>'e yazar. Dosya yeni oluşturulur; Unix'te modu 0600'dür ve
    /// secret yazılmadan önce açık tanıtıcıdan okunarak doğrulanır (<see cref="OwnerOnlyFile"/> kuralı).
    /// </summary>
    /// <exception cref="MasterKeyException">
    /// Dosya varsa <see cref="MasterKeyFailure.AlreadyExists"/> (dosya değişmez); üst dizin yoksa ya da yazılamazsa
    /// <see cref="MasterKeyFailure.Unreadable"/>; Unix'te oluşturulan dosyada grup ya da diğer kullanıcılar için izin
    /// biti varsa <see cref="MasterKeyFailure.PermissionsNotEnforced"/> (dosyaya yazılmadan silinir).
    /// </exception>
    public static MasterKey Create(string path) => Create(path, OperatingSystem.IsWindows() ? null : ReadMode);

    /// <summary>
    /// <see cref="Create(string)"/>'in test seam'i: <paramref name="readMode"/> null değilse dosya oluşturulunca, secret
    /// yazılmadan önce açık tanıtıcının modu onunla okunur ve <see cref="EnsureOwnerOnly"/>'den geçer. Denetim
    /// platforma bağlı değildir.
    /// </summary>
    internal static MasterKey Create(string path, Func<SafeFileHandle, UnixFileMode>? readMode)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        if (File.Exists(path))
        {
            throw new MasterKeyException(MasterKeyFailure.AlreadyExists, path);
        }

        MasterKey? key = null;
        Span<byte> content = stackalloc byte[EncodedKeyLength + 1];
        var created = false;
        try
        {
            using (var stream = new FileStream(path, OwnerOnlyFile.CreateNewOptions()))
            {
                created = true;

                // drvfs, CIFS ve vfat istenen modu yok sayar. Mod yazımdan önce denetlenir: grup ya da diğerlerine açık
                // dosyaya anahtarın tek baytı da düşmez. Mod, yol değil açık tanıtıcı üzerinden okunur.
                if (readMode is not null)
                {
                    EnsureOwnerOnly(readMode(stream.SafeFileHandle), path);
                }

                key = MasterKey.Generate();
                Base64.EncodeToUtf8(key.Key, content, out _, out _);
                content[EncodedKeyLength] = (byte)'\n';
                stream.Write(content);
                stream.Flush(flushToDisk: true);
            }

            return key;
        }
        catch (MasterKeyException)
        {
            // Tanıtıcı using'den çıkılırken kapanmıştır (Windows'ta açık dosya silinemez).
            key?.Dispose();
            TryDelete(path);
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            key?.Dispose();
            if (created)
            {
                // Yarım yazılmış dosya kalırsa sonraki Create AlreadyExists, Load InvalidFormat verirdi.
                TryDelete(path);
            }
            else if (File.Exists(path))
            {
                // Varlık denetimiyle CreateNew arasında başka bir süreç dosyayı oluşturdu.
                throw new MasterKeyException(MasterKeyFailure.AlreadyExists, path);
            }

            throw MasterKeyException.Unreadable(path, ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(content);
        }
    }

    /// <summary>Master key'i <paramref name="path"/>'ten okur.</summary>
    /// <exception cref="MasterKeyException">
    /// Dosya yoksa <see cref="MasterKeyFailure.Missing"/>; 1 024 bayttan büyükse ya da içerik 32 baytın base64
    /// yazımı değilse <see cref="MasterKeyFailure.InvalidFormat"/>; Unix'te grup ya da diğer için izin biti varsa ya da
    /// Linux'ta dosyanın sahibi etkin kullanıcı ya da root değilse veya sahip okunamazsa (sahip kuralı,
    /// <see cref="OwnerOnlyFile.IsOwnerOnly(Microsoft.Win32.SafeHandles.SafeFileHandle)"/>)
    /// <see cref="MasterKeyFailure.InsecurePermissions"/>; G/Ç hatasında <see cref="MasterKeyFailure.Unreadable"/>.
    /// </exception>
    public static MasterKey Load(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);

        // Bir fazla bayt okunur; denetimden sonra büyüyen dosya da yakalanır.
        Span<byte> content = stackalloc byte[MaxFileSize + 1];
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (stream.Length > MaxFileSize)
            {
                throw new MasterKeyException(MasterKeyFailure.InvalidFormat, path);
            }

            // Mod açık tanıtıcıdan okunur; yol üzerinden okumak denetimle okuma arasında dosya değişimine açık olurdu.
            if (!OperatingSystem.IsWindows() && !OwnerOnlyFile.IsOwnerOnly(stream.SafeFileHandle))
            {
                throw new MasterKeyException(MasterKeyFailure.InsecurePermissions, path);
            }

            var length = stream.ReadAtLeast(content, content.Length, throwOnEndOfStream: false);
            if (length > MaxFileSize)
            {
                throw new MasterKeyException(MasterKeyFailure.InvalidFormat, path);
            }

            return Parse(content[..length], path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new MasterKeyException(MasterKeyFailure.Missing, path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            // NotSupportedException: aranamayan dosya (ör. FIFO) uzunluk sorgusunda.
            throw MasterKeyException.Unreadable(path, ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(content);
        }
    }

    /// <summary>
    /// <paramref name="mode"/>'da grup ya da diğer kullanıcılar için izin biti varsa
    /// <see cref="MasterKeyFailure.PermissionsNotEnforced"/> fırlatır.
    /// </summary>
    internal static void EnsureOwnerOnly(UnixFileMode mode, string path)
    {
        if (OwnerOnlyFile.HasGroupOrOtherAccess(mode))
        {
            throw new MasterKeyException(MasterKeyFailure.PermissionsNotEnforced, path);
        }
    }

    [UnsupportedOSPlatform("windows")]
    private static UnixFileMode ReadMode(SafeFileHandle handle) => File.GetUnixFileMode(handle);

    private static MasterKey Parse(ReadOnlySpan<byte> content, string path)
    {
        if (content.EndsWith("\r\n"u8))
        {
            content = content[..^2];
        }
        else if (content.EndsWith("\n"u8))
        {
            content = content[..^1];
        }

        // Uzunluk ayrıca denetlenir: çözücü boşlukları atlar, dosyada yalnız 44 base64 karakteri kabul edilir.
        Span<byte> key = stackalloc byte[MasterKey.KeySize];
        try
        {
            if (content.Length != EncodedKeyLength
                || Base64.DecodeFromUtf8(content, key, out var consumed, out var written) != OperationStatus.Done
                || consumed != EncodedKeyLength
                || written != MasterKey.KeySize)
            {
                throw new MasterKeyException(MasterKeyFailure.InvalidFormat, path);
            }

            return MasterKey.FromBytes(key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Asıl hata (Unreadable ya da PermissionsNotEnforced) çağırana döner; silme hatası onu gölgelememeli.
        }
    }
}
