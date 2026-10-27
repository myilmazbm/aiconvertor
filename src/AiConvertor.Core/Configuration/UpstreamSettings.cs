using System.Text.Json.Serialization;

namespace AiConvertor.Core.Configuration;

// Upstream dayanıklılık ve bağlantı alanları (FR-2.4–2.9). Model yalnız yazılan değeri taşır: null alan "yazılmadı"
// demektir ve varsayılanı (UpstreamDefaults) Gateway derlemesi uygular. Null alanlar yazılmaz; böylece bu alanları
// kullanmayan snapshot'ların kanonik çıktısı M2 biçimiyle bayt olarak aynı kalır (docs/snapshot-bicimi.md "Yazma").

/// <summary>Upstream'in health check ayarları (FR-2.5). Doğrulamada en az bir alt nesne tanımlı olmalıdır.</summary>
public sealed record HealthCheckSettings
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ActiveHealthCheckSettings? Active { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public PassiveHealthCheckSettings? Passive { get; init; }
}

/// <summary>Aktif health check: hedef başına periyodik GET.</summary>
public sealed record ActiveHealthCheckSettings
{
    /// <summary>Yoklama yolu; hedef URL'sine eklenir. Değişken çözülmez.</summary>
    public required string Path { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? IntervalSeconds { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? TimeoutSeconds { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? UnhealthyThreshold { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? HealthyThreshold { get; init; }
}

/// <summary>Pasif health check: gerçek trafikteki ardışık hatalarla hedefin geçici dışlanması.</summary>
public sealed record PassiveHealthCheckSettings
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? FailureThreshold { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? ReactivationSeconds { get; init; }
}

/// <summary>Hedef başına devre kesici (FR-2.4).</summary>
public sealed record CircuitBreakerSettings
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? WindowSeconds { get; init; }

    // Enum alanı nesne varsa daima yazılır.
    public CircuitThresholdType ThresholdType { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? Threshold { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? SleepSeconds { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? HalfOpen { get; init; }

    /// <summary>
    /// Devre penceresinde hata sayılan 5xx durum kodları (3G-5); null ise bütün 5xx hatadır. Listede olmayan 5xx devre için
    /// başarıdır; pasif sağlık ve retry bu listeden etkilenmez.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<int>? FailureStatuses { get; init; }
}

/// <summary>Upstream yanıtının hangi durumda hata sayılacağı (FR-2.9).</summary>
public sealed record ErrorHandlingSettings
{
    private readonly IReadOnlyList<int> _statuses = [];

    public required ErrorHandlingType Type { get; init; }

    /// <summary><c>status_list</c> tipinde hata sayılan durum kodları; diğer tiplerde boştur.</summary>
    public IReadOnlyList<int> Statuses
    {
        get => _statuses;
        init => _statuses = value ?? [];
    }
}

/// <summary>
/// Upstream'in retry ayarları (FR-2.6). Yeniden deneme ve failover davranışı docs/snapshot-bicimi.md'dedir.
/// </summary>
public sealed record RetrySettings
{
    private readonly IReadOnlyList<int> _statuses = [];

    /// <summary>Primary hedefte en çok yeniden deneme sayısı; 0 yeniden denenmez demektir.</summary>
    public required int Count { get; init; }

    // Enum alanı nesne varsa daima yazılır.
    public BackoffType Backoff { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? DelayMs { get; init; }

    /// <summary>Yalnız <c>exponential</c> gecikmede verilebilir.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? Multiplier { get; init; }

    /// <summary>Yalnız <c>exponential</c> gecikmede verilebilir.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? MaxDelayMs { get; init; }

    /// <summary>İletildikten sonraki zaman aşımı ve bağlantı kopmasında yeniden denenir (idempotency kuralıyla).</summary>
    public bool OnTimeout { get; init; }

    /// <summary>Yeniden denemeyi tetikleyen upstream durum kodları.</summary>
    public IReadOnlyList<int> Statuses
    {
        get => _statuses;
        init => _statuses = value ?? [];
    }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? BudgetPercent { get; init; }
}

/// <summary>Upstream'e giden bağlantıların ayarları (FR-2.7, FR-2.8).</summary>
public sealed record ConnectionSettings
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? ConnectTimeoutSeconds { get; init; }

    // Enum alanları nesne varsa daima yazılır.
    public ConnectionPoolType Pool { get; init; }

    /// <summary>İzlenecek en çok yönlendirme sayısı; yönlendirme yalnız aynı origin'e izlenir.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? MaxRedirects { get; init; }

    public BackendHttpVersion HttpVersion { get; init; }

    /// <summary>
    /// Hedeflerin sunucu sertifikasını doğrulayan, ortamın <c>environment.tls.truststores</c>'undaki paketin adı
    /// (K-031 (d)); null ise sistem kökleri kullanılır. Yalnız <c>https</c> hedeflerle yazılabilir.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Truststore { get; init; }
}
