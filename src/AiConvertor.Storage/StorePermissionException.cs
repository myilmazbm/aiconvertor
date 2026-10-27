namespace AiConvertor.Storage;

/// <summary>
/// Unix'te bir veritabanı dosyası 0600'e daraltıldıktan sonra hâlâ grup ya da diğerlerine açık kaldığında fırlatılır;
/// dosya sistemi POSIX izinlerini uygulamıyordur (ör. drvfs, CIFS, vfat). Depo açılmaz (fail-closed,
/// docs/depolama.md "Dosya izinleri (Unix)"). Mesaj yalnız yolu içerir.
/// </summary>
public sealed class StorePermissionException : IOException
{
    /// <summary>İzni uygulanamayan dosya için istisna oluşturur.</summary>
    public StorePermissionException(string path)
        : base(CreateMessage(path))
    {
        Path = path;
    }

    /// <summary>Hâlâ grup ya da diğerlerine açık olan dosyanın yolu.</summary>
    public string Path { get; }

    private static string CreateMessage(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        return "The database file '" + path
            + "' is still accessible by group or others after being restricted to 0600; use a file system that enforces POSIX permissions.";
    }
}
