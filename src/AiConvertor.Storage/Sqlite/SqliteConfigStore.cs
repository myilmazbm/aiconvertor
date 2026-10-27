using Microsoft.Data.Sqlite;

namespace AiConvertor.Storage.Sqlite;

/// <summary>
/// Gömülü SQLite yapılandırma deposu (K-003; docs/depolama.md). Veritabanını <see cref="SqliteDatabase"/> girişiyle
/// açar (<see cref="SqliteSynchronous.Full"/>, boyut tavanı yok); her işlem havuzdan bir bağlantı alır. Yazma işlemleri
/// süreç içinde bir semaforla sıralanır, sonra <c>BEGIN IMMEDIATE</c> açılır; böylece süreç içinde SQLITE_BUSY ve meşgul
/// bekleme oluşmaz. <c>busy_timeout</c> yalnız aynı dosyayı açan ikinci bir süreç içindir.
/// </summary>
public sealed class SqliteConfigStore : IConfigStore
{
    /// <summary>
    /// Audit aramasının süre bütçesi (7M2-4, K-036 (g) 2026-10-17 eki). Bütçe sorgu çağrısıyla başlar ve deponun
    /// <see cref="TimeProvider"/>'ıyla ölçülür; yapılandırılmaz.
    /// </summary>
    internal static readonly TimeSpan AuditQueryTimeout = TimeSpan.FromSeconds(10);

    private readonly SqliteDatabase _database;
    private readonly TimeProvider _time;

    // Dispose edilmez: açık bir işlem depo dispose edildikten sonra da semaforu bırakabilmelidir.
    private readonly SemaphoreSlim _writeGate = new(1, 1);
    private int _disposed;

    /// <summary>Verilen yoldaki veritabanı dosyası için depo oluşturur; dosya <see cref="InitializeAsync"/>'te açılır.</summary>
    public SqliteConfigStore(string databasePath, TimeProvider timeProvider)
    {
        ArgumentException.ThrowIfNullOrEmpty(databasePath);
        ArgumentNullException.ThrowIfNull(timeProvider);
        _time = timeProvider;
        _database = new SqliteDatabase(databasePath, new SqliteDatabaseOptions());
    }

    /// <summary>
    /// Test seam'i: Unix'te <see cref="InitializeAsync"/> dosya modlarını <paramref name="readMode"/> ile okur.
    /// Windows'ta okuyucu çağrılmaz.
    /// </summary>
    internal SqliteConfigStore(string databasePath, TimeProvider timeProvider, Func<string, UnixFileMode> readMode)
    {
        ArgumentException.ThrowIfNullOrEmpty(databasePath);
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentNullException.ThrowIfNull(readMode);
        _time = timeProvider;
        _database = new SqliteDatabase(databasePath, new SqliteDatabaseOptions(), readMode);
    }

    /// <summary>
    /// Test seam'i: bağlantı havuzdan alındıktan hemen sonra, açılış kapısı tutulurken çağrılır. Üretimde null'dır.
    /// </summary>
    internal Func<SqliteConnection, Task>? ConnectionOpened
    {
        get => _database.ConnectionOpened;
        init => _database.ConnectionOpened = value;
    }

    /// <summary>
    /// Test seam'i (mimari §5): audit sorgusunda kesme işleyicisi (<see cref="SqliteInterrupt.InterruptOn"/>) kurulduktan
    /// hemen sonra, deyim çalışmadan önce çağrılır. Kanca sorgunun komutunu ve bağlı belirtecini (çağıran ve bütçe)
    /// alır. Üretimde null'dır.
    /// </summary>
    internal Func<SqliteCommand, CancellationToken, Task>? AuditInterruptInstalled { get; init; }

    /// <inheritdoc />
    /// <remarks>
    /// Unix'te bağlantı açılmadan önce veritabanı dosyaları 0600'e daraltılır (<see cref="SqliteDatabase.InitializeAsync"/>).
    /// <see cref="IOException"/> (<see cref="StorePermissionException"/> dahil) ve
    /// <see cref="UnauthorizedAccessException"/> bağlantı açılmadan çağırana gider.
    /// </remarks>
    public async Task InitializeAsync(CancellationToken ct)
    {
        ThrowIfDisposed();
        await _writeGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ThrowIfDisposed();
            await _database.InitializeAsync(ct).ConfigureAwait(false);
            await using var connection = await _database.OpenAsync(ct).ConfigureAwait(false);
            await SqliteMigrations.ApplyAsync(connection, _time, ct).ConfigureAwait(false);
        }
        finally
        {
            _writeGate.Release();
        }
    }

    /// <inheritdoc />
    public async Task<IConfigTransaction> BeginAsync(StoreAccess access, CancellationToken ct)
    {
        if (access is not (StoreAccess.Read or StoreAccess.Write))
        {
            throw new ArgumentOutOfRangeException(nameof(access));
        }

        ThrowIfDisposed();
        var write = access == StoreAccess.Write;
        if (write)
        {
            await _writeGate.WaitAsync(ct).ConfigureAwait(false);
        }

        SqliteConnection? connection = null;
        try
        {
            ThrowIfDisposed();
            connection = await _database.OpenAsync(ct).ConfigureAwait(false);
            var transaction = connection.BeginTransaction(deferred: !write);
            return new SqliteConfigTransaction(connection, transaction, _time, write ? _writeGate : null,
                AuditInterruptInstalled);
        }
        catch
        {
            if (connection is not null)
            {
                await connection.DisposeAsync().ConfigureAwait(false);
            }

            if (write)
            {
                _writeGate.Release();
            }

            throw;
        }
    }

    /// <summary>
    /// Bu deponun bağlantı havuzunu açılış kapısının içinde boşaltır (<see cref="SqliteDatabase.DisposeAsync"/>).
    /// Sonrasında veritabanı dosyası ve <c>-wal</c>/<c>-shm</c> dosyaları kopyalanabilir ve silinebilir. Açık işlemler
    /// kapanınca bağlantıları havuza dönmeden kapanır.
    /// </summary>
    public ValueTask DisposeAsync() =>
        Interlocked.Exchange(ref _disposed, 1) == 0 ? _database.DisposeAsync() : ValueTask.CompletedTask;

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
}
