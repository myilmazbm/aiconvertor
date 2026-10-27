using System.Runtime.Versioning;
using AiConvertor.Core.Security;

namespace AiConvertor.Storage.Sqlite;

/// <summary>
/// Bir SQLite veritabanının dosya kümesi ve Unix'teki izin kuralı (docs/depolama.md "Dosya izinleri (Unix)").
/// Kümeyi bilen tek yer burasıdır; izin bitleri ve 0600 oluşturma <see cref="OwnerOnlyFile"/>'dan gelir. Her SQLite
/// veritabanı (yapılandırma, M7 log deposu) bunu <see cref="SqliteDatabase"/> girişiyle kullanır.
/// </summary>
internal static class SqliteFiles
{
    /// <summary>Veritabanı dosyası ve SQLite'ın yanına açtığı <c>-wal</c> ve <c>-shm</c> dosyaları.</summary>
    internal static IReadOnlyList<string> FilePaths(string databasePath) =>
        [databasePath, databasePath + "-wal", databasePath + "-shm"];

    /// <summary>
    /// Bağlantı açılmadan önce çağrılır. Veritabanı dosyası yoksa 0600 modla boş oluşturulur. Var olan dosyalardan grup
    /// ya da diğerlerine açık olanlar 0600'e daraltılır ve mod <paramref name="readMode"/> ile yeniden okunur. Bu sırada
    /// yok olan <c>-wal</c> ya da <c>-shm</c> dosyası atlanır.
    /// </summary>
    /// <exception cref="StorePermissionException">
    /// Daraltmadan sonra dosya hâlâ grup ya da diğerlerine açıksa (dosya sistemi POSIX izinlerini uygulamıyor). Bu çağrıda
    /// oluşturulan veritabanı dosyası silinir; var olan dosyalara dokunulmaz.
    /// </exception>
    [UnsupportedOSPlatform("windows")]
    internal static void Restrict(string databasePath, Func<string, UnixFileMode> readMode)
    {
        ArgumentException.ThrowIfNullOrEmpty(databasePath);
        ArgumentNullException.ThrowIfNull(readMode);

        // SQLite'ın unix VFS'i -wal ve -shm dosyalarını veritabanı dosyasının moduyla oluşturur; ilk oluşturma 0600
        // olunca sonrakiler de 0600'dür. SQLite'a bırakılsaydı dosya umask'a göre (genelde 0644) açılırdı.
        var created = CreateIfMissing(databasePath);
        var paths = FilePaths(databasePath);
        for (var i = 0; i < paths.Count; i++)
        {
            try
            {
                RestrictFile(paths[i], readMode, created ? databasePath : null);
            }
            catch (FileNotFoundException) when (i > 0)
            {
                // Varlık denetimiyle mod okuması arasında pencere kalmasın (M5c TOCTOU): -wal ve -shm'yi başka bir
                // bağlantının kapanışı her an silebilir; yok olan dosyanın modu yoktur. Veritabanı dosyasının yokluğu
                // ise hatadır: SQLite onu umask moduyla yeniden oluştururdu.
            }
        }
    }

    [UnsupportedOSPlatform("windows")]
    private static void RestrictFile(string path, Func<string, UnixFileMode> readMode, string? createdDatabase)
    {
        if (!OwnerOnlyFile.HasGroupOrOtherAccess(readMode(path)))
        {
            return;
        }

        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);

        // drvfs, CIFS ve vfat istenen modu yok sayar; sonuç okunmadan güvenilirse açılış sessizce açık kalırdı.
        if (OwnerOnlyFile.HasGroupOrOtherAccess(readMode(path)))
        {
            if (createdDatabase is not null)
            {
                TryDelete(createdDatabase);
            }

            throw new StorePermissionException(path);
        }
    }

    [UnsupportedOSPlatform("windows")]
    private static bool CreateIfMissing(string databasePath)
    {
        if (File.Exists(databasePath))
        {
            return false;
        }

        try
        {
            // SQLite sıfır baytlık dosyayı boş veritabanı sayar.
            new FileStream(databasePath, OwnerOnlyFile.CreateNewOptions()).Dispose();
            return true;
        }
        catch (IOException) when (File.Exists(databasePath))
        {
            // Varlık denetimiyle CreateNew arasında başka bir süreç dosyayı oluşturdu; modu daraltma adımında denetlenir.
            return false;
        }
    }

    // Silinemese de çağıran izin hatasını görür; kalan boş dosya sonraki açılışta aynı denetimden geçer.
    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }
}
