namespace AiConvertor.Spi.Logging;

/// <summary>Bir isteğin trafik log kaydı (MR-11, FR-11). Değerleri Gateway üretir.</summary>
/// <remarks>
/// İstemci verisi ve secret taşıyabildiği için record değil sealed sınıftır: <c>ToString</c> yalnız tip adını yazar,
/// alan değerlerini yazmaz. İsteğe bağlı yeni <c>init</c> özelliği sonradan Minor artışla eklenebilir.
/// </remarks>
public sealed class TrafficLogRecord
{
    /// <summary>İsteğin alındığı an.</summary>
    public required DateTimeOffset Timestamp { get; init; }

    /// <summary>Snapshot'taki ortam adı.</summary>
    public required string Environment { get; init; }

    /// <summary>Eşleşen proxy'nin kimliği; istek bir proxy'ye eşleşmediyse null.</summary>
    public string? ProxyId { get; init; }

    /// <summary>İsteğin HTTP metodu.</summary>
    public required string Method { get; init; }

    /// <summary>İstek yolu; sorgu dizesi içermez.</summary>
    public required string Path { get; init; }

    /// <summary>İstemciye dönen HTTP durum kodu.</summary>
    public required int Status { get; init; }

    /// <summary>İsteğin Gateway'de geçirdiği toplam süre, milisaniye.</summary>
    public required double DurationMilliseconds { get; init; }

    /// <summary>FR-4.7 ile çözülen istemci adresi; çözülmemişse null.</summary>
    public string? ClientIp { get; init; }

    /// <summary>İsteğin korelasyon kimliği.</summary>
    public required string CorrelationId { get; init; }

    /// <summary>W3C Trace Context trace-id'si; backend isteğine taşınanla aynıdır (MR-11).</summary>
    public required string TraceId { get; init; }

    /// <summary>Gateway'in ya da bir politikanın ürettiği hata yanıtının kodu (<c>ERR-nnn</c>); aksi halde null.</summary>
    public string? ErrorCode { get; init; }
}

/// <summary>Yapılandırılmış bir trafik log hedefi örneği (MR-10, MR-11).</summary>
/// <remarks>
/// <see cref="WriteAsync"/> istek yolunda çağrılmaz: log hattı kayıtları sınırlı bir kuyruktan asenkron ve toplu verir.
/// Hedefin hatası ya da zaman aşımı yalnız o hedefi etkiler; istek yolunu ve diğer hedefleri etkilemez (MR-10).
/// Hedef secret'ları ve kayıt içeriğini kendi loglarına, istisna mesajlarına ya da metriklerine yazmaz.
/// </remarks>
public interface ILogSink
{
    /// <summary>Bu örneğin adı; örnekler arasında benzersizdir ve metriklerde ve tanılamada hedefi tanımlar.</summary>
    string Name { get; }

    /// <summary>Bir kayıt grubunu hedefe yazar.</summary>
    /// <param name="batch">Kayıtlar, geliş sırasıyla. Liste yalnız çağrı süresince geçerlidir; hedef onu saklamaz.</param>
    /// <param name="cancellationToken">Hattın zaman aşımını ya da kapanışını bildirir.</param>
    ValueTask WriteAsync(IReadOnlyList<TrafficLogRecord> batch, CancellationToken cancellationToken);
}
