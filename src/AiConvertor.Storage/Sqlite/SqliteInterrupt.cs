using Microsoft.Data.Sqlite;
using SQLitePCL;

namespace AiConvertor.Storage.Sqlite;

/// <summary>
/// Çalışan SQLite deyimini bir iptal belirteciyle keser (K-036 (g) 2026-10-17 eki; docs/depolama.md "SQLite açılış
/// girişi"). Microsoft.Data.Sqlite 10.0.12 çalışan deyimi kesmez: belirteç yalnız adımlar arasında denetlenir ve
/// <see cref="SqliteCommand.Cancel"/> bir şey yapmaz. Yardımcı, SQLitePCLRaw.core'un (Microsoft.Data.Sqlite'ın
/// bağımlılığı) yalnız <c>sqlite3_progress_handler</c> çağrısını kullanır; çağrı yalnız bu dosyadadır. Yapılandırma
/// deposunun audit araması ve Analytics'in log araması bunu kullanır.
/// </summary>
public static class SqliteInterrupt
{
    /// <summary>İşleyicinin çağrıldığı VM komutu aralığı.</summary>
    internal const int Instructions = 1_000;

    // Statik alan: temsilci GC'de toplanmaz. Geri çağrı ayırmaz ve fırlatmaz; durum kutulanmış belirteçtir. İşleyici olay
    // beklemez, durum denetler: deyimden önce iptal edilen belirteç ilk geri çağrıda keser.
    private static readonly delegate_progress Handler = static state =>
        state is CancellationToken token && token.IsCancellationRequested ? 1 : 0;

    /// <summary>
    /// Açık bağlantıya ilerleme işleyicisi kurar. <paramref name="token"/> iptal edilince bağlantıdaki deyim en geç
    /// 1 000 VM komutu sonra <c>SQLITE_INTERRUPT</c> (9) ile biter; Microsoft.Data.Sqlite bunu
    /// <see cref="SqliteException"/> olarak verir. Bağlantıda bir anda tek işleyici vardır; yeni kurulum öncekinin
    /// yerini alır.
    /// </summary>
    /// <returns>Dispose'u işleyiciyi kaldırır; bağlantı havuza dönmeden çağrılmalıdır. İkinci çağrı etkisizdir.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="connection"/> null.</exception>
    /// <exception cref="InvalidOperationException">Bağlantı açık değil.</exception>
    public static IDisposable InterruptOn(SqliteConnection connection, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(connection);
        var db = connection.Handle ?? throw new InvalidOperationException("The connection is not open.");
        raw.sqlite3_progress_handler(db, Instructions, Handler, token);
        return new Installed(db);
    }

    // Havuz açıktır: kalan işleyici bağlantının sonraki kullanıcısının (yazım, budama, aynı işlemin sonraki deyimi)
    // deyimlerini keserdi.
    private sealed class Installed(sqlite3 db) : IDisposable
    {
        private sqlite3? _db = db;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _db, null) is { } installed)
            {
                raw.sqlite3_progress_handler(installed, 0, null, null);
            }
        }
    }
}
