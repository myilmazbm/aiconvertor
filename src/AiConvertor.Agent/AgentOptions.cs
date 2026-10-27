using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Net;
using AiConvertor.Core.Security;
using AiConvertor.Core.Sync;

namespace AiConvertor.Agent;

/// <summary>
/// Agent'ın <c>Agent</c> yapılandırma bölümü (docs/senkron-protokolu.md "Ajan: yapılandırma ve yerel durum").
/// Değerler yüklemede doğrulanır; geçersiz değer <see cref="AgentConfigurationException"/> verir.
/// </summary>
public sealed class AgentOptions
{
    internal const string ControlPlaneUrlKey = "Agent:ControlPlaneUrl";
    internal const string DataDirectoryKey = "Agent:DataDirectory";
    internal const string WorkerNameKey = "Agent:WorkerName";
    internal const string EnrollmentTokenKey = "Agent:EnrollmentToken";
    internal const string EnrollmentTokenFileKey = "Agent:EnrollmentTokenFile";

    /// <summary>systemd'nin <c>LoadCredential=</c> dosyalarının dizinini hizmete bildirdiği ortam değişkeni.</summary>
    internal const string CredentialsDirectoryVariable = "CREDENTIALS_DIRECTORY";

    /// <summary>Token dosyasının en büyük boyutu; büyük dosya geçersiz token sayılır.</summary>
    internal const int MaxEnrollmentTokenFileBytes = 1024;

    internal const string DefaultDataDirectory = "data/agent";

    internal const string InvalidControlPlaneUrlMessage =
        "Agent:ControlPlaneUrl must be an absolute https URL without path, query or fragment.";

    internal const string InvalidDataDirectoryMessage = "Agent:DataDirectory is not a valid path.";
    internal const string InvalidWorkerNameMessage = "Agent:WorkerName must be a valid identifier.";
    internal const string InvalidEnrollmentTokenMessage = "Agent:EnrollmentToken is not a valid enrollment token.";

    internal const string EnrollmentTokenConflictMessage =
        "Agent:EnrollmentToken and Agent:EnrollmentTokenFile must not both be set.";

    internal const string EnrollmentTokenFileNotFullyQualifiedMessage =
        "Agent:EnrollmentTokenFile must be a fully qualified path.";

    internal const string InvalidEnrollmentTokenFileMessage =
        "Agent:EnrollmentTokenFile does not contain a valid enrollment token.";

    internal const string InsecureEnrollmentTokenFileMessage =
        "Agent:EnrollmentTokenFile must be accessible only by its owner (chmod 600) and owned by the service user or root.";

    internal const string UnreadableEnrollmentTokenFileMessage = "Agent:EnrollmentTokenFile could not be read.";

    // Katı çözücü: geçersiz UTF-8 yerine U+FFFD koymaz, istisna verir.
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private AgentOptions(
        Uri controlPlaneUrl, string dataDirectory, string? workerName, EnrollmentToken? enrollmentToken,
        string? enrollmentTokenText, string? enrollmentTokenFile)
    {
        ControlPlaneUrl = controlPlaneUrl;
        DataDirectory = dataDirectory;
        WorkerName = workerName;
        EnrollmentToken = enrollmentToken;
        EnrollmentTokenText = enrollmentTokenText;
        EnrollmentTokenFile = enrollmentTokenFile;
    }

    /// <summary>Kontrol düzleminin iç adresi: mutlak <c>https</c>, yolu boş ya da <c>/</c>.</summary>
    public Uri ControlPlaneUrl { get; }

    /// <summary>Agent veri dizininin mutlak yolu (varsayılan: içerik kökü altında <c>data/agent</c>).</summary>
    public string DataDirectory { get; }

    /// <summary>Kayıtta bildirilecek Worker adı; verilmemişse null.</summary>
    public string? WorkerName { get; }

    /// <summary>
    /// Kayıt token'ı (doğrudan anahtardan ya da token dosyasından); verilmemişse ya da token dosyası yoksa null.
    /// Secret'ı <see cref="ToString"/>'e yazılmaz.
    /// </summary>
    public EnrollmentToken? EnrollmentToken { get; }

    /// <summary>Token dosyasının yapılandırılan tam nitelikli yolu; anahtar verilmemişse null.</summary>
    public string? EnrollmentTokenFile { get; }

    /// <summary>
    /// Kayıt token'ının metni; yalnız <c>enroll</c> isteğine yazılır (<see cref="Core.Sync.EnrollmentToken"/> metni geri
    /// vermez). Secret taşır: loga, olaya ve mesaja yazılmaz.
    /// </summary>
    internal string? EnrollmentTokenText { get; }

    /// <summary>
    /// Bölümü <paramref name="read"/> ile okur. Değeri null olan anahtar verilmemiş sayılır; boş dize ise verilmiş ve
    /// geçersizdir (fail-closed). Göreli veri dizini <paramref name="contentRootPath"/>'e göre çözülür. Token dosyasının
    /// izin kuralı systemd kimlik bilgisi dizinini <c>CREDENTIALS_DIRECTORY</c> ortam değişkeninden alır.
    /// </summary>
    /// <exception cref="AgentConfigurationException">Bir değer kurala uymuyor; mesaj değeri içermez.</exception>
    public static AgentOptions Load(Func<string, string?> read, string contentRootPath) =>
        Load(read, contentRootPath, Environment.GetEnvironmentVariable(CredentialsDirectoryVariable));

    /// <summary>
    /// <see cref="Load(Func{string, string?}, string)"/>'in iç dikişi: kimlik bilgisi dizini ortam değişkeni yerine
    /// <paramref name="credentialsDirectory"/>'den gelir (testler sürecin ortamını değiştirmez).
    /// </summary>
    /// <exception cref="AgentConfigurationException">Bir değer kurala uymuyor; mesaj değeri içermez.</exception>
    internal static AgentOptions Load(Func<string, string?> read, string contentRootPath, string? credentialsDirectory)
    {
        ArgumentNullException.ThrowIfNull(read);
        ArgumentException.ThrowIfNullOrEmpty(contentRootPath);

        var controlPlaneUrl = ParseControlPlaneUrl(read(ControlPlaneUrlKey));
        var dataDirectory = ResolveDataDirectory(read(DataDirectoryKey) ?? DefaultDataDirectory, contentRootPath);

        var workerName = read(WorkerNameKey);
        if (workerName is not null && !ConfigNames.IsIdentifier(workerName))
        {
            throw new AgentConfigurationException(InvalidWorkerNameMessage);
        }

        var tokenText = read(EnrollmentTokenKey);
        var tokenFile = read(EnrollmentTokenFileKey);
        if (tokenText is not null && tokenFile is not null)
        {
            throw new AgentConfigurationException(EnrollmentTokenConflictMessage);
        }

        EnrollmentToken? token = null;
        if (tokenFile is not null)
        {
            (token, tokenText) = ReadTokenFile(tokenFile, credentialsDirectory);
        }
        else if (tokenText is not null && !EnrollmentToken.TryParse(tokenText, out token))
        {
            throw new AgentConfigurationException(InvalidEnrollmentTokenMessage);
        }

        return new AgentOptions(
            controlPlaneUrl, dataDirectory, workerName, token, token is null ? null : tokenText, tokenFile);
    }

    /// <summary>
    /// Kimlik bilgisi dizini kuralının eşitliği: <paramref name="credentialsDirectory"/> tam nitelikliyse, sondaki ayırıcı
    /// atılmış tam yolu <paramref name="fullPath"/>'in üst dizinine ordinal eşitse true. Değer yoksa, boşsa, tam
    /// nitelikli değilse ya da yollardan biri çözülemiyorsa false (sıkı kural uygulanır).
    /// </summary>
    internal static bool IsInCredentialsDirectory(string fullPath, string? credentialsDirectory)
    {
        ArgumentNullException.ThrowIfNull(fullPath);
        if (string.IsNullOrEmpty(credentialsDirectory) || !Path.IsPathFullyQualified(credentialsDirectory))
        {
            return false;
        }

        try
        {
            var directory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(credentialsDirectory));
            var parent = Path.GetDirectoryName(Path.GetFullPath(fullPath));
            return parent is not null && string.Equals(directory, parent, StringComparison.Ordinal);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    /// <summary>
    /// Ayarların özeti; token yalnız <c>aic1.&lt;id&gt;.***</c> olarak yazılır, token dosyasının yolu olduğu gibi yazılır.
    /// </summary>
    public override string ToString() =>
        $"AgentOptions(ControlPlaneUrl={ControlPlaneUrl}, DataDirectory={DataDirectory}, " +
        $"WorkerName={WorkerName ?? "-"}, EnrollmentToken={EnrollmentToken?.ToString() ?? "-"}, " +
        $"EnrollmentTokenFile={EnrollmentTokenFile ?? "-"})";

    // Token dosyası (K-011 notu (e)): yoksa token verilmemiştir (işletmeci kayıttan sonra yalnız dosyayı siler). İzin
    // tanıtıcıdan, içerikten önce denetlenir: yol üzerinden ikinci bir okuma yoktur ve reddedilen dosyanın içeriği belleğe
    // alınmaz. İletiler yolu ve değeri içermez; iç istisna taşınmaz.
    private static (EnrollmentToken? Token, string? Text) ReadTokenFile(string path, string? credentialsDirectory)
    {
        if (!Path.IsPathFullyQualified(path))
        {
            throw new AgentConfigurationException(EnrollmentTokenFileNotFullyQualifiedMessage);
        }

        // Bir fazla bayt okunur: sınırı aşan (ya da denetimden sonra büyüyen) dosya da yakalanır.
        Span<byte> content = stackalloc byte[MaxEnrollmentTokenFileBytes + 1];
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (!OperatingSystem.IsWindows() && !HasAllowedPermissions(stream, path, credentialsDirectory))
            {
                throw new AgentConfigurationException(InsecureEnrollmentTokenFileMessage);
            }

            var length = stream.ReadAtLeast(content, content.Length, throwOnEndOfStream: false);
            if (length > MaxEnrollmentTokenFileBytes)
            {
                throw new AgentConfigurationException(InvalidEnrollmentTokenFileMessage);
            }

            return ParseTokenFile(content[..length]);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return (null, null);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException
                                       or ArgumentException)
        {
            // Dizin yolu, erişim reddi ve geçersiz yol karakteri de buradadır.
            throw new AgentConfigurationException(UnreadableEnrollmentTokenFileMessage);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(content);
        }
    }

    // İzin kuralı (Unix): systemd kimlik bilgisi dizinindeki dosyada yalnız sahip kuralı (ACL'li tmpfs'te dosya root
    // sahipli 0440 görünür; dizin hizmete özel ve salt okunurdur), öteki her yolda "yalnız sahibine açık" kuralı.
    [UnsupportedOSPlatform("windows")]
    private static bool HasAllowedPermissions(FileStream stream, string path, string? credentialsDirectory) =>
        IsInCredentialsDirectory(path, credentialsDirectory)
            ? OwnerOnlyFile.HasTrustedOwner(stream.SafeFileHandle)
            : OwnerOnlyFile.IsOwnerOnly(stream.SafeFileHandle);

    // UTF-8 çözülür (baştaki BOM atlanır); baştaki ve sondaki ASCII boşluk, sekme, CR ve LF kırpılır. Boş içerik, geçersiz
    // UTF-8 ya da biçim dışı token geçersizdir.
    private static (EnrollmentToken Token, string Text) ParseTokenFile(ReadOnlySpan<byte> content)
    {
        if (content.StartsWith(Encoding.UTF8.Preamble))
        {
            content = content[Encoding.UTF8.Preamble.Length..];
        }

        content = content.Trim(" \t\r\n"u8);
        string text;
        try
        {
            text = StrictUtf8.GetString(content);
        }
        catch (DecoderFallbackException)
        {
            throw new AgentConfigurationException(InvalidEnrollmentTokenFileMessage);
        }

        return EnrollmentToken.TryParse(text, out var token)
            ? (token, text)
            : throw new AgentConfigurationException(InvalidEnrollmentTokenFileMessage);
    }

    private static Uri ParseControlPlaneUrl(string? value)
    {
        // Yol, sorgu, fragment ve userinfo ham metinde denetlenir: Uri nokta segmentlerini ve boş sorguyu
        // normalleştirir, "https://h/?" gibi bir yazım ayrıştırmadan sonra ayırt edilemezdi.
        if (value is null
            || !UrlAuthority.TrySplit(value, out var authority, out var remainder)
            || authority.Length == 0
            || authority.Contains('@', StringComparison.Ordinal)
            || remainder is not ("" or "/")
            || !Uri.TryCreate(value, UriKind.Absolute, out var uri)
            || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal)
            || uri.Host.Length == 0)
        {
            throw new AgentConfigurationException(InvalidControlPlaneUrlMessage);
        }

        return uri;
    }

    private static string ResolveDataDirectory(string value, string contentRootPath)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new AgentConfigurationException(InvalidDataDirectoryMessage);
        }

        try
        {
            return Path.GetFullPath(value, contentRootPath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new AgentConfigurationException(InvalidDataDirectoryMessage);
        }
    }
}
