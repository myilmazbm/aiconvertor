namespace AiConvertor.Core.Configuration;

/// <summary>
/// Upstream dayanıklılık alanlarının varsayılanları. Snapshot modeli yazılmayan alanı null taşır; bu değerleri Gateway
/// derlemesi uygular. Anlamlar docs/snapshot-bicimi.md alan tablolarındadır.
/// </summary>
public static class UpstreamDefaults
{
    /// <summary>Proxy başına toplam istek süresi (saniye; retry ve failover dahil).</summary>
    public const int DeadlineSeconds = 60;

    /// <summary>Upstream başına, Worker başına eşzamanlı istek sınırı (bulkhead).</summary>
    public const int MaxConcurrentRequests = 200;

    public const int ActiveIntervalSeconds = 30;
    public const int ActiveTimeoutSeconds = 5;
    public const int ActiveUnhealthyThreshold = 3;
    public const int ActiveHealthyThreshold = 2;

    public const int PassiveFailureThreshold = 5;
    public const int PassiveReactivationSeconds = 30;

    public const int CircuitWindowSeconds = 10;

    /// <summary><c>count</c> tipinde pencere içindeki hata sayısı eşiği.</summary>
    public const int CircuitCountThreshold = 5;

    /// <summary><c>percent</c> tipinde pencere içindeki hata yüzdesi eşiği.</summary>
    public const int CircuitPercentThreshold = 50;

    public const int CircuitSleepSeconds = 30;
    public const bool CircuitHalfOpen = true;

    /// <summary>Yeniden denemeden önceki gecikme (milisaniye); üstel gecikmede ilk gecikmedir.</summary>
    public const int RetryDelayMs = 100;

    /// <summary>Üstel gecikmede her denemedeki çarpan.</summary>
    public const int RetryMultiplier = 2;

    /// <summary>Üstel gecikmenin üst sınırı (milisaniye).</summary>
    public const int RetryMaxDelayMs = 2000;

    /// <summary>Pencere içindeki yeniden denemelerin, başarılı isteklere oranla en çok yüzdesi (retry bütçesi).</summary>
    public const int RetryBudgetPercent = 20;

    public const int ConnectTimeoutSeconds = 5;

    /// <summary>İzlenecek en çok yönlendirme sayısı; 0 yönlendirme izlenmez demektir.</summary>
    public const int MaxRedirects = 0;

    /// <summary>Bağlantı kapısı doluyken en uzun bekleme (milisaniye; K-042 (i)).</summary>
    public const int PoolWaitTimeoutMs = 1000;

    /// <summary>Sticky çerezinin geçerlilik süresi (saniye; K-042 (e)).</summary>
    public const int StickyTtlSeconds = 3600;

    // --- Yapılandırılamayan sabitler ---

    /// <summary>Retry bütçesinin pencere başına, başarılı istek sayısından bağımsız taban izni.</summary>
    public const int RetryBudgetMinimumPerWindow = 3;

    /// <summary>Retry bütçesi penceresinin süresi (saniye).</summary>
    public const int RetryBudgetWindowSeconds = 10;

    /// <summary>Yüzde modunda devrenin açılabilmesi için pencerede gereken en az istek sayısı.</summary>
    public const int CircuitMinimumRequests = 10;

    /// <summary>
    /// Aynı anda pasif olarak dışlanabilecek primary hedeflerin en çok yüzdesi; oran ne olursa olsun en az bir hedef
    /// dışlanabilir.
    /// </summary>
    public const int PassiveMaxEjectionPercent = 50;
}
