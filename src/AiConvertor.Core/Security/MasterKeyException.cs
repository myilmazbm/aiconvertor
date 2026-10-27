namespace AiConvertor.Core.Security;

/// <summary>Master key dosyası işleminin başarısızlık nedeni (docs/anahtar-yonetimi.md).</summary>
public enum MasterKeyFailure
{
    /// <summary>Dosya yok.</summary>
    Missing = 0,

    /// <summary>Oluşturulacak dosya zaten var; dosyaya dokunulmadı.</summary>
    AlreadyExists = 1,

    /// <summary>
    /// Unix'te grup ya da diğer kullanıcılar için izin biti var (mod 0600 ya da 0400 olmalıdır) ya da Linux'ta dosyanın
    /// sahibi hizmet hesabı (etkin kullanıcı) ya da root değil veya okunamadı.
    /// </summary>
    InsecurePermissions = 2,

    /// <summary>İçerik base64 ile yazılmış 32 bayt değil ya da dosya 1 024 bayttan büyük.</summary>
    InvalidFormat = 3,

    /// <summary>Dosya ya da üst dizini okunamadı veya yazılamadı (G/Ç hatası, erişim reddi, olmayan üst dizin).</summary>
    Unreadable = 4,

    /// <summary>
    /// Unix'te oluşturulan dosyada grup ya da diğer kullanıcılar için izin biti var: dosya sistemi POSIX izinlerini
    /// uygulamıyor (ör. WSL drvfs, CIFS, vfat). Mod secret yazılmadan önce denetlenir; dosya tek bayt yazılmadan silinir.
    /// </summary>
    PermissionsNotEnforced = 5,
}

/// <summary>
/// Master key dosyası okunamadığında ya da oluşturulamadığında fırlatılır. Mesaj sabit İngilizcedir ve yalnız dosya
/// yolunu içerir; dosya içeriğini ve anahtar baytlarını asla içermez.
/// </summary>
public sealed class MasterKeyException : Exception
{
    internal MasterKeyException(MasterKeyFailure reason, string path)
        : base(CreateMessage(reason, path))
    {
        Reason = reason;
    }

    // İç istisna yalnız G/Ç hatasında taşınır; BCL'nin G/Ç istisnaları yol içerir, dosya içeriği içermez.
    private MasterKeyException(string path, Exception inner)
        : base(CreateMessage(MasterKeyFailure.Unreadable, path), inner)
    {
        Reason = MasterKeyFailure.Unreadable;
    }

    /// <summary>Başarısızlık nedeni.</summary>
    public MasterKeyFailure Reason { get; }

    internal static MasterKeyException Unreadable(string path, Exception inner) => new(path, inner);

    private static string CreateMessage(MasterKeyFailure reason, string path) => reason switch
    {
        MasterKeyFailure.Missing => $"Master key file '{path}' was not found.",
        MasterKeyFailure.AlreadyExists => $"Master key file '{path}' already exists; it was not modified.",
        MasterKeyFailure.InsecurePermissions =>
            $"Master key file '{path}' must be accessible only by its owner (mode 0600 or 0400) and owned by the service user or root.",
        MasterKeyFailure.InvalidFormat =>
            $"Master key file '{path}' is not a valid master key file; it must contain 32 bytes in base64 followed by a newline.",
        MasterKeyFailure.PermissionsNotEnforced =>
            $"Master key file '{path}' was created, but the file system does not enforce its 0600 mode; use a file system with POSIX permissions.",
        _ => $"Master key file '{path}' could not be accessed.",
    };
}
