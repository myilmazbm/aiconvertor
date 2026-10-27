namespace AiConvertor.Storage.Sqlite;

/// <summary>
/// <see cref="SqliteDatabase"/> seçenekleri (docs/depolama.md "SQLite açılış girişi"). <c>foreign_keys</c> ve
/// <c>busy_timeout</c> seçenek değildir; her bağlantıda sabittir.
/// </summary>
public sealed class SqliteDatabaseOptions
{
    /// <summary><see cref="MaxDatabaseBytes"/>'ın en küçük değeri: 1 MiB.</summary>
    public const long MaxDatabaseBytesLowerBound = 1_048_576;

    /// <summary><see cref="MaxDatabaseBytes"/>'ın en büyük değeri: 1 TiB.</summary>
    public const long MaxDatabaseBytesUpperBound = 1_099_511_627_776;

    private readonly SqliteSynchronous _synchronous = SqliteSynchronous.Full;
    private readonly long? _maxDatabaseBytes;

    /// <summary>Her bağlantıda yazılan <c>PRAGMA synchronous</c> değeri. Varsayılan <see cref="SqliteSynchronous.Full"/>.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Tanımsız değer.</exception>
    public SqliteSynchronous Synchronous
    {
        get => _synchronous;
        init
        {
            if (value is not (SqliteSynchronous.Full or SqliteSynchronous.Normal))
            {
                throw new ArgumentOutOfRangeException(nameof(value), value, "Unknown synchronous mode.");
            }

            _synchronous = value;
        }
    }

    /// <summary>
    /// Veritabanı dosyasının bayt tavanı; null ise sınırsız. Her bağlantıda
    /// <c>max_page_count = ⌊MaxDatabaseBytes / page_size⌋</c> ve <c>journal_size_limit</c> 64 MiB yazılır.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">
    /// Değer <see cref="MaxDatabaseBytesLowerBound"/> – <see cref="MaxDatabaseBytesUpperBound"/> aralığı dışında.
    /// </exception>
    public long? MaxDatabaseBytes
    {
        get => _maxDatabaseBytes;
        init
        {
            if (value is { } bytes)
            {
                ArgumentOutOfRangeException.ThrowIfLessThan(bytes, MaxDatabaseBytesLowerBound, nameof(value));
                ArgumentOutOfRangeException.ThrowIfGreaterThan(bytes, MaxDatabaseBytesUpperBound, nameof(value));
            }

            _maxDatabaseBytes = value;
        }
    }
}

/// <summary>Bağlantının <c>PRAGMA synchronous</c> düzeyi.</summary>
public enum SqliteSynchronous
{
    /// <summary><c>FULL</c> (2): her commit diske eşitlenir; güç kesintisinde commit edilmiş işlem kaybolmaz.</summary>
    Full = 0,

    /// <summary><c>NORMAL</c> (1): WAL'da commit checkpoint'e dek eşitlenmez; güç kesintisinde son işlemler kaybolabilir.</summary>
    Normal = 1,
}
