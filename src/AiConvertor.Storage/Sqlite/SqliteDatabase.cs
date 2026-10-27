using System.Globalization;
using Microsoft.Data.Sqlite;

namespace AiConvertor.Storage.Sqlite;

/// <summary>
/// Bir SQLite veritabanının tek açılış girişi (docs/depolama.md "SQLite açılış girişi"): dosya kümesi ve Unix'te 0600,
/// WAL, bağlantı pragmaları, isteğe bağlı boyut tavanı ve süreç genelinde dosya yolu başına açılış kapısı. Şema, göç ve
/// SQL çağıranındır. Yapılandırma deposu ve log deposu (Analytics) bu girişi kullanır.
/// </summary>
/// <remarks>
/// Bağlantı dizesi dışarı verilmez ve değişmez: <c>Mode=ReadWriteCreate</c>, <c>Pooling=true</c>, <c>DefaultTimeout=5</c>.
/// </remarks>
public sealed class SqliteDatabase : IAsyncDisposable
{
    // Bağlantıya özgü ve kalıcı olmayan ayarlar; havuzdan gelen bağlantıda da her açılışta yeniden yazılır.
    private const string ConstantPragmas = "PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000; ";
    private const string JournalSizeLimitPragma = " PRAGMA journal_size_limit=67108864;";

    // Havuz bağlantı dizesi başınadır; aynı dosyayı açan her örnek aynı kapıyı paylaşmalıdır (T-M6b-DZ-06). Windows'ta
    // dosya adları büyük/küçük harfe duyarsızdır.
    private static readonly Dictionary<string, OpenGate> Gates =
        new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

    private static readonly Lock GatesLock = new();

    private readonly string _databasePath;
    private readonly string _connectionString;
    private readonly string _basePragmas;
    private readonly long? _maxDatabaseBytes;
    private readonly Func<string, UnixFileMode>? _readMode;
    private readonly string _gateKey;
    private readonly OpenGate _gate;

    // Boyut tavanı varsa page_size'a bağlıdır; WAL'a geçen veritabanında sayfa boyu değişmediği için InitializeAsync
    // sonunda bir kez yazılır. O zamana dek her açılışta page_size okunur.
    private string? _pragmas;
    private int _disposed;

    /// <summary>Verilen yoldaki veritabanı için giriş oluşturur; dosya <see cref="InitializeAsync"/>'te hazırlanır.</summary>
    /// <exception cref="ArgumentException"><paramref name="databasePath"/> boş ya da geçersiz.</exception>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> null.</exception>
    public SqliteDatabase(string databasePath, SqliteDatabaseOptions options)
        : this(databasePath, options, readMode: null)
    {
    }

    /// <summary>
    /// Test seam'i: Unix'te <see cref="InitializeAsync"/> dosya modlarını <paramref name="readMode"/> ile okur; null ise
    /// <see cref="File.GetUnixFileMode(string)"/>. Windows'ta okuyucu çağrılmaz.
    /// </summary>
    internal SqliteDatabase(string databasePath, SqliteDatabaseOptions options, Func<string, UnixFileMode>? readMode)
    {
        ArgumentException.ThrowIfNullOrEmpty(databasePath);
        ArgumentNullException.ThrowIfNull(options);
        _databasePath = databasePath;
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = true,
            DefaultTimeout = 5,
        }.ToString();
        _basePragmas = ConstantPragmas + (options.Synchronous == SqliteSynchronous.Normal
            ? "PRAGMA synchronous=NORMAL;"
            : "PRAGMA synchronous=FULL;");
        _maxDatabaseBytes = options.MaxDatabaseBytes;
        _pragmas = _maxDatabaseBytes is null ? _basePragmas : null;
        _readMode = readMode;

        // Kayıt en sondadır: kurucu kapıyı aldıktan sonra fırlatsaydı başvuru sayısı sızardı.
        _gateKey = Path.GetFullPath(databasePath);
        _gate = AcquireGate(_gateKey);
    }

    /// <summary>
    /// Test seam'i: bağlantı havuzdan alındıktan hemen sonra, açılış kapısı tutulurken çağrılır. Üretimde null'dır.
    /// </summary>
    internal Func<SqliteConnection, Task>? ConnectionOpened { get; set; }

    /// <summary>
    /// Unix'te veritabanı dosyalarını bağlantıdan önce 0600'e daraltır (<see cref="SqliteFiles.Restrict"/>), sonra
    /// <c>journal_mode=WAL</c> yazar. Başarısız çağrı durumu değiştirmez; yöntem yeniden çağrılabilir.
    /// </summary>
    /// <remarks>
    /// <see cref="IOException"/> (<see cref="StorePermissionException"/> dahil) ve <see cref="UnauthorizedAccessException"/>
    /// bağlantı açılmadan çağırana gider; bağlantı hataları <see cref="SqliteException"/> olarak gelir.
    /// </remarks>
    public async Task InitializeAsync(CancellationToken ct)
    {
        ThrowIfDisposed();

        // Bağlantıdan önce: SQLite dosyayı kendisi oluştursaydı mod umask'a göre (genelde 0644) olurdu.
        if (!OperatingSystem.IsWindows())
        {
            SqliteFiles.Restrict(_databasePath, _readMode ?? File.GetUnixFileMode);
        }

        await using var connection = await OpenAsync(ct).ConfigureAwait(false);
        await using (var journal = connection.CreateCommand())
        {
            // WAL kalıcıdır ve işlem dışında yazılmalıdır; okuyucular yazıcıyı beklemez.
            journal.CommandText = "PRAGMA journal_mode=WAL;";
            await journal.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        if (Volatile.Read(ref _pragmas) is null)
        {
            Volatile.Write(ref _pragmas, await SizedPragmasAsync(connection, ct).ConfigureAwait(false));
        }
    }

    /// <summary>
    /// Havuzdan bir bağlantı alır ve bağlantı pragmalarını tek komutla yazar: <c>foreign_keys=ON</c>,
    /// <c>busy_timeout=5000</c>, <c>synchronous</c> ve tavan verilmişse <c>max_page_count</c> ile
    /// <c>journal_size_limit</c>. Havuzdan alma açılış kapısıyla sıralanır; pragmalar kapının dışındadır.
    /// </summary>
    /// <returns>Açık bağlantı; dispose etmek çağıranındır.</returns>
    /// <exception cref="ObjectDisposedException">Giriş dispose edilmiş.</exception>
    public async Task<SqliteConnection> OpenAsync(CancellationToken ct)
    {
        ThrowIfDisposed();
        var connection = new SqliteConnection(_connectionString);
        try
        {
            await _gate.Semaphore.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                // Kapıyı dispose'tan sonra alan açılış, temizlenmiş havuza yeni bağlantı koymaz.
                ThrowIfDisposed();
                await connection.OpenAsync(ct).ConfigureAwait(false);
                if (ConnectionOpened is { } opened)
                {
                    await opened(connection).ConfigureAwait(false);
                }
            }
            finally
            {
                _gate.Semaphore.Release();
            }

            var pragmas = Volatile.Read(ref _pragmas) ?? await SizedPragmasAsync(connection, ct).ConfigureAwait(false);
            await using var command = connection.CreateCommand();
            command.CommandText = pragmas;
            await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>
    /// Açılış kapısını alır, bağlantı havuzunu <see cref="SqliteConnection.ClearPool"/> ile boşaltır ve kapıyı bırakır;
    /// uçuştaki bir açılış bitmeden havuz boşaltılmaz. Açık bağlantılar kapanınca havuza dönmeden kapanır; sonrasında
    /// veritabanı dosyası ve <c>-wal</c>/<c>-shm</c> dosyaları kopyalanabilir ve silinebilir. İkinci çağrı etkisizdir.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            await _gate.Semaphore.WaitAsync().ConfigureAwait(false);
            try
            {
                using var connection = new SqliteConnection(_connectionString);
                SqliteConnection.ClearPool(connection);
            }
            finally
            {
                _gate.Semaphore.Release();
            }
        }
        finally
        {
            ReleaseGate(_gateKey, _gate);
        }
    }

    private async Task<string> SizedPragmasAsync(SqliteConnection connection, CancellationToken ct)
    {
        if (_maxDatabaseBytes is not { } maxBytes)
        {
            return _basePragmas;
        }

        await using var command = connection.CreateCommand();
        command.CommandText = "PRAGMA page_size;";
        var pageSize = (long)(await command.ExecuteScalarAsync(ct).ConfigureAwait(false))!;
        return string.Create(CultureInfo.InvariantCulture,
            $"{_basePragmas} PRAGMA max_page_count={maxBytes / pageSize};{JournalSizeLimitPragma}");
    }

    /// <summary>Test seam'i: yolun açılış kapısı kayıtlıysa (dispose edilmemiş bir örnek varsa) true.</summary>
    internal static bool HasGate(string databasePath)
    {
        var key = Path.GetFullPath(databasePath);
        lock (GatesLock)
        {
            return Gates.ContainsKey(key);
        }
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

    private static OpenGate AcquireGate(string key)
    {
        lock (GatesLock)
        {
            if (!Gates.TryGetValue(key, out var gate))
            {
                gate = new OpenGate();
                Gates.Add(key, gate);
            }

            gate.References++;
            return gate;
        }
    }

    private static void ReleaseGate(string key, OpenGate gate)
    {
        lock (GatesLock)
        {
            if (--gate.References == 0)
            {
                Gates.Remove(key);
            }
        }
    }

    /// <summary>
    /// Bir dosya yolunun açılış kapısı (T-M6b-DZ-06). Microsoft.Data.Sqlite 10.0.12 havuzdan verdiği bağlantıyı havuz
    /// kilidi dışında etkinleştirir: önce "etkin" işaretler, sonra dış bağlantıya bağlar. Arada havuzu boş bulan başka
    /// bir açılış sızmış bağlantı taramasında onu sızmış sayıp havuza geri koyar ve kendisi alır; iki işlem aynı sqlite3
    /// tanıtıcısını kullanır. Semafor dispose edilmez: bekleme tanıtıcısı kullanılmaz, kapanan örneğin bekleyen açılışları
    /// da onu bırakabilmelidir.
    /// </summary>
    private sealed class OpenGate
    {
        internal SemaphoreSlim Semaphore { get; } = new(1, 1);

        // GatesLock altında okunur ve yazılır.
        internal int References { get; set; }
    }
}
