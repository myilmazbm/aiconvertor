namespace AiConvertor.Analytics.Logs;

/// <summary>Log deposunun çağırana verdiği hatanın nedeni (K-036 (d)).</summary>
public enum LogStoreFailure
{
    /// <summary>Depo açılamadı, göç uygulanamadı ya da SQLite başka bir hata verdi.</summary>
    Unavailable = 0,

    /// <summary>Arama tavanı dolu; arama beklemeden reddedildi.</summary>
    Busy = 1,

    /// <summary>Boyut tavanı ya da disk doldu (<c>SQLITE_FULL</c>); yazım geri alındı.</summary>
    Full = 2,

    /// <summary>Arama süre bütçesinde bitmedi; kısmi sonuç dönmez (7M2-3).</summary>
    Timeout = 3,
}

/// <summary>
/// Log deposu isteği yerine getiremediğinde fırlatılır (docs/gozlemlenebilirlik.md "Log deposu"). Kontrol düzlemi
/// çalışmayı sürdürür; uç 503 döner (MR-8). İleti nedene göre sabittir ve kayıt içeriği taşımaz; SQLite hatası varsa
/// iç istisnadadır.
/// </summary>
public sealed class LogStoreUnavailableException : Exception
{
    /// <summary>Verilen nedenle istisna oluşturur.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Tanımsız neden.</exception>
    public LogStoreUnavailableException(LogStoreFailure reason)
        : this(reason, null)
    {
    }

    /// <summary>Verilen neden ve iç istisnayla istisna oluşturur.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Tanımsız neden.</exception>
    public LogStoreUnavailableException(LogStoreFailure reason, Exception? innerException)
        : base(MessageFor(reason), innerException)
    {
        Reason = reason;
    }

    /// <summary>Hatanın nedeni.</summary>
    public LogStoreFailure Reason { get; }

    private static string MessageFor(LogStoreFailure reason) => reason switch
    {
        LogStoreFailure.Unavailable => "The log store is unavailable.",
        LogStoreFailure.Busy => "The log store is busy.",
        LogStoreFailure.Full => "The log store is full.",
        LogStoreFailure.Timeout => "The log search did not complete within its time budget.",
        _ => throw new ArgumentOutOfRangeException(nameof(reason), reason, "Unknown log store failure."),
    };
}
