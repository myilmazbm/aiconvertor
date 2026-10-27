namespace AiConvertor.Analytics.Logs;

/// <summary>
/// Log deposunun seçenekleri (K-036 (d); docs/gozlemlenebilirlik.md "Log deposu"). Değerler <c>init</c> anında denetlenir;
/// aralık dışı değer <see cref="ArgumentOutOfRangeException"/> fırlatır. Yapılandırma anahtarlarını kontrol düzlemi bağlar.
/// </summary>
public sealed class TrafficLogStoreOptions
{
    /// <summary><see cref="RetentionDays"/>'in en küçük değeri.</summary>
    public const int MinRetentionDays = 1;

    /// <summary><see cref="RetentionDays"/>'in en büyük değeri (yaklaşık 10 yıl).</summary>
    public const int MaxRetentionDays = 3_650;

    /// <summary><see cref="RetentionDays"/>'in varsayılanı.</summary>
    public const int DefaultRetentionDays = 30;

    /// <summary><see cref="MaxDatabaseBytes"/>'ın en küçük değeri: 64 MiB.</summary>
    public const long MaxDatabaseBytesLowerBound = 67_108_864;

    /// <summary><see cref="MaxDatabaseBytes"/>'ın en büyük değeri: 1 TiB.</summary>
    public const long MaxDatabaseBytesUpperBound = 1_099_511_627_776;

    /// <summary><see cref="MaxDatabaseBytes"/>'ın varsayılanı: 10 GiB.</summary>
    public const long DefaultMaxDatabaseBytes = 10_737_418_240;

    /// <summary><see cref="PruneInterval"/>'ın varsayılanı: 1 saat.</summary>
    public static readonly TimeSpan DefaultPruneInterval = TimeSpan.FromHours(1);

    // MR-8: süresi dolan kayıt en geç 24 sa içinde silinir; her tur süresi dolan bütün satırları siler.
    private static readonly TimeSpan MaxPruneInterval = TimeSpan.FromDays(1);

    private readonly string _databasePath = "";
    private readonly int _retentionDays = DefaultRetentionDays;
    private readonly long _maxDatabaseBytes = DefaultMaxDatabaseBytes;
    private readonly TimeSpan _pruneInterval = DefaultPruneInterval;

    /// <summary>Log veritabanı dosyasının yolu (ör. <c>logs.db</c>). Dosya ilk kullanımda oluşturulur.</summary>
    /// <exception cref="ArgumentException">Boş yol.</exception>
    public required string DatabasePath
    {
        get => _databasePath;
        init
        {
            ArgumentException.ThrowIfNullOrEmpty(value);
            _databasePath = value;
        }
    }

    /// <summary>Kayıtların saklama süresi (gün): [<see cref="MinRetentionDays"/>, <see cref="MaxRetentionDays"/>].</summary>
    /// <exception cref="ArgumentOutOfRangeException">Aralık dışı değer.</exception>
    public int RetentionDays
    {
        get => _retentionDays;
        init
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(value, MinRetentionDays);
            ArgumentOutOfRangeException.ThrowIfGreaterThan(value, MaxRetentionDays);
            _retentionDays = value;
        }
    }

    /// <summary>
    /// Veritabanı dosyasının bayt tavanı: [<see cref="MaxDatabaseBytesLowerBound"/>,
    /// <see cref="MaxDatabaseBytesUpperBound"/>]. Tavanı aşan yazım <see cref="LogStoreFailure.Full"/> verir.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">Aralık dışı değer.</exception>
    public long MaxDatabaseBytes
    {
        get => _maxDatabaseBytes;
        init
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(value, MaxDatabaseBytesLowerBound);
            ArgumentOutOfRangeException.ThrowIfGreaterThan(value, MaxDatabaseBytesUpperBound);
            _maxDatabaseBytes = value;
        }
    }

    /// <summary>
    /// Saklama budamasının dönemi; yalnız DI ile değişir. Sıfırdan büyük ve en çok 1 gündür.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">Aralık dışı değer.</exception>
    public TimeSpan PruneInterval
    {
        get => _pruneInterval;
        init
        {
            ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(value, TimeSpan.Zero);
            ArgumentOutOfRangeException.ThrowIfGreaterThan(value, MaxPruneInterval);
            _pruneInterval = value;
        }
    }
}
