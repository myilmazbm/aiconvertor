using System.Diagnostics.Metrics;

namespace AiConvertor.Gateway;

/// <summary>
/// Gateway trafik hattının, trafik dinleyicisi bağlantı sınırlarının, trafik logu kuyruğunun, izlemenin ve TLS
/// malzemesinin ölçümleri (FR-2.4, FR-2.6, FR-2.7,
/// FR-11.1, FR-11.5, FR-17.4): Meter <c>AiConvertor.Gateway</c>, uygulamanın <see cref="IMeterFactory"/>'si ile kurulur; Meter'ın ömrü
/// fabrikanındır ve DI kapanışında dispose edilir. Upstream sayaçlarının tek etiketi <c>proxy_id</c>'dir. Dışa aktarım
/// M7'dedir. Tekildir; istek yolunda ayırma yapmaz.
/// </summary>
internal sealed class GatewayMetrics
{
    public const string MeterName = "AiConvertor.Gateway";
    public const string RetryBudgetExhaustedName = "aiconvertor.gateway.upstream.retry_budget_exhausted";
    public const string BulkheadRejectedName = "aiconvertor.gateway.upstream.bulkhead_rejected";
    public const string PoolWaitTimeoutName = "aiconvertor.gateway.upstream.pool_wait_timeout";
    public const string ReadAheadName = "aiconvertor.gateway.upstream.read_ahead";
    public const string CircuitOpenCappedName = "aiconvertor.gateway.upstream.circuit_open_capped";
    public const string TlsIdentitiesRetiredName = "aiconvertor.gateway.tls.identities.retired";
    public const string TlsCertificateDaysRemainingName = "aiconvertor.gateway.tls.certificate.days_remaining";
    public const string TlsHandshakesRejectedName = "aiconvertor.gateway.tls.handshakes.rejected";
    public const string LogsDroppedName = "aiconvertor.gateway.logs.dropped";
    public const string LogsQueuedName = "aiconvertor.gateway.logs.queued";
    public const string TracingActiveName = "aiconvertor.gateway.tracing.active";
    public const string TracingRequestsName = "aiconvertor.gateway.tracing.requests";
    public const string ConnectionsRejectedName = "aiconvertor.gateway.connections.rejected";
    public const string ProxyIdTag = "proxy_id";
    public const string KindTag = "kind";
    public const string NameTag = "name";
    public const string ReasonTag = "reason";
    public const string NoCertificateReason = "no_certificate";
    public const string QueueFullReason = "queue_full";
    public const string InvalidReason = "invalid";
    public const string TotalLimitReason = "total_limit";
    public const string AddressLimitReason = "address_limit";

    private static readonly KeyValuePair<string, object?> NoCertificate = new(ReasonTag, NoCertificateReason);
    private static readonly KeyValuePair<string, object?> QueueFull = new(ReasonTag, QueueFullReason);
    private static readonly KeyValuePair<string, object?> Invalid = new(ReasonTag, InvalidReason);
    private static readonly KeyValuePair<string, object?> TotalLimit = new(ReasonTag, TotalLimitReason);
    private static readonly KeyValuePair<string, object?> AddressLimit = new(ReasonTag, AddressLimitReason);

    private readonly Meter _meter;
    private readonly Counter<long> _retryBudgetExhausted;
    private readonly Counter<long> _bulkheadRejected;
    private readonly Counter<long> _poolWaitTimeout;
    private readonly Counter<long> _readAhead;
    private readonly Counter<long> _circuitOpenCapped;
    private readonly Counter<long> _tlsIdentitiesRetired;
    private readonly Counter<long> _tlsHandshakesRejected;
    private readonly Counter<long> _logsDropped;
    private readonly Counter<long> _tracingRequests;
    private readonly Counter<long> _connectionsRejected;

    public GatewayMetrics(IMeterFactory meterFactory)
    {
        ArgumentNullException.ThrowIfNull(meterFactory);
        _meter = meterFactory.Create(MeterName);
        _retryBudgetExhausted = _meter.CreateCounter<long>(RetryBudgetExhaustedName, "{attempt}",
            "Upstream attempts not made because the retry budget of the proxy was exhausted.");
        _bulkheadRejected = _meter.CreateCounter<long>(BulkheadRejectedName, "{request}",
            "Requests rejected without waiting because the concurrency limit of the upstream was reached.");
        _poolWaitTimeout = _meter.CreateCounter<long>(PoolWaitTimeoutName, "{request}",
            "Requests not sent because no upstream connection became free within the pool wait timeout.");
        _readAhead = _meter.CreateCounter<long>(ReadAheadName, "{response}",
            "Responses read ahead under pressure whose upstream concurrency slot was released before the client write.");
        _circuitOpenCapped = _meter.CreateCounter<long>(CircuitOpenCappedName, "{circuit}",
            "Circuit breaker openings not made because the cap of primary targets out of rotation was reached.");
        _tlsIdentitiesRetired = _meter.CreateCounter<long>(TlsIdentitiesRetiredName, "{identity}",
            "Retired server TLS contexts whose certificates were disposed.");
        _tlsHandshakesRejected = _meter.CreateCounter<long>(TlsHandshakesRejectedName, "{handshake}",
            "TLS handshakes of the HTTPS traffic listener rejected by the gateway, by reason.");
        _logsDropped = _meter.CreateCounter<long>(LogsDroppedName, "{record}",
            "Traffic log records dropped because the queue was full or the record did not match the record rule.");
        _tracingRequests = _meter.CreateCounter<long>(TracingRequestsName, "{request}",
            "Requests whose trace was recorded while tracing was on.");
        _connectionsRejected = _meter.CreateCounter<long>(ConnectionsRejectedName, "{connection}",
            "Traffic listener connections closed before the handshake because a connection limit was reached, by reason.");
    }

    /// <summary>Retry bütçesi tükendiği için yapılmayan deneme.</summary>
    public void RetryBudgetExhausted(string proxyId) =>
        _retryBudgetExhausted.Add(1, new KeyValuePair<string, object?>(ProxyIdTag, proxyId));

    /// <summary>Bulkhead dolu olduğu için reddedilen istek (ERR-306).</summary>
    public void BulkheadRejected(string proxyId) =>
        _bulkheadRejected.Add(1, new KeyValuePair<string, object?>(ProxyIdTag, proxyId));

    /// <summary>Bağlantı kapısında süresi dolan ve gönderilmeyen istek (ERR-307).</summary>
    public void PoolWaitTimeout(string proxyId) =>
        _poolWaitTimeout.Add(1, new KeyValuePair<string, object?>(ProxyIdTag, proxyId));

    /// <summary>
    /// Yanıt ön okuması (açık kip; T-M9c-DZ-03) upstream gövdesini sonuna dek okudu ve bulkhead yuvasını istemci yazımı
    /// beklenmeden bıraktı. İşletmeci ön okumayı açınca etkisini bu sayaçla görür.
    /// </summary>
    public void ReadAhead(string proxyId) =>
        _readAhead.Add(1, new KeyValuePair<string, object?>(ProxyIdTag, proxyId));

    /// <summary>Eşiği aşan devre, ortak tavan dolu olduğu için açılmadı (3G-5).</summary>
    public void CircuitOpenCapped(string proxyId) =>
        _circuitOpenCapped.Add(1, new KeyValuePair<string, object?>(ProxyIdTag, proxyId));

    /// <summary>Emekli sunucu TLS bağlamının sertifikaları dispose edildi.</summary>
    public void TlsIdentityRetired() => _tlsIdentitiesRetired.Add(1);

    /// <summary>HTTPS dinleyicisinde etkin snapshot'ın sunucu sertifikası olmadığı için kesilen el sıkışma.</summary>
    public void TlsHandshakeRejectedNoCertificate() => _tlsHandshakesRejected.Add(1, NoCertificate);

    /// <summary>
    /// Kuyruk dolu olduğu ya da kayıt kuralına uymadığı için düşen trafik logu kaydı. Her artış <c>reason</c> etiketini
    /// taşır (7M-4); etiketsiz seri yazılmaz. Etiket çiftleri statiktir; istek yolunda ayırma yoktur.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">Tanımsız neden.</exception>
    public void LogRecordDropped(LogDropReason reason) => _logsDropped.Add(1, reason switch
    {
        LogDropReason.QueueFull => QueueFull,
        LogDropReason.Invalid => Invalid,
        _ => throw new ArgumentOutOfRangeException(nameof(reason), reason, "Unknown log drop reason."),
    });

    /// <summary>İzi kurulan istek.</summary>
    public void TracingRequestStarted() => _tracingRequests.Add(1);

    /// <summary>
    /// Trafik dinleyicisinde bağlantı sınırı dolu olduğu için el sıkışmadan önce kesilen bağlantı
    /// (<see cref="Hosting.TrafficConnectionLimiter"/>). Etiket çiftleri statiktir.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">Tanımsız neden.</exception>
    public void ConnectionRejected(ConnectionLimitReason reason) => _connectionsRejected.Add(1, reason switch
    {
        ConnectionLimitReason.TotalLimit => TotalLimit,
        ConnectionLimitReason.AddressLimit => AddressLimit,
        _ => throw new ArgumentOutOfRangeException(nameof(reason), reason, "Unknown connection limit reason."),
    });

    /// <summary>
    /// İzleme açıkken 1, kapalıyken 0 olan göstergeyi kurar. Tek bir izleyici kurar; gösterge Meter'la birlikte yaşar.
    /// </summary>
    public ObservableGauge<int> CreateTracingActive(Func<int> observe) =>
        _meter.CreateObservableGauge(TracingActiveName, observe, description:
            "1 while request tracing is on, 0 otherwise.");

    /// <summary>
    /// Trafik logu kuyruğundaki kayıt sayısının göstergesini kurar. Tek bir izleyici kurar; gösterge Meter'la birlikte
    /// yaşar.
    /// </summary>
    public ObservableGauge<int> CreateLogsQueued(Func<int> observe) =>
        _meter.CreateObservableGauge(LogsQueuedName, observe, "{record}",
            "Traffic log records waiting in the queue for the agent.");

    /// <summary>
    /// Sertifikaların kalan gün göstergesini kurar (etiketler <c>kind</c> ve <c>name</c>). Tek bir izleyici kurar;
    /// gösterge Meter'la birlikte yaşar.
    /// </summary>
    public ObservableGauge<int> CreateCertificateDaysRemaining(Func<IEnumerable<Measurement<int>>> observe) =>
        _meter.CreateObservableGauge(TlsCertificateDaysRemainingName, observe, "d",
            "Days until the earliest expiry of a keystore leaf or of the certificates in a truststore.");
}

/// <summary>
/// Trafik logu kaydının düşme nedeni; <c>aiconvertor.gateway.logs.dropped</c>'ın <c>reason</c> etiketi (K-036 (d) 7M-4
/// seçimi; docs/gozlemlenebilirlik.md "Trafik logu").
/// </summary>
internal enum LogDropReason
{
    /// <summary>Kuyruk doluydu (<c>queue_full</c>).</summary>
    QueueFull,

    /// <summary>Kayıt, kayıt kuralına uymadı (<c>invalid</c>).</summary>
    Invalid,
}

/// <summary>
/// Trafik bağlantısının ret nedeni; <c>aiconvertor.gateway.connections.rejected</c>'ın <c>reason</c> etiketi
/// (T-M9b-03; docs/gozlemlenebilirlik.md "Araçlar").
/// </summary>
internal enum ConnectionLimitReason
{
    /// <summary>Toplam bağlantı sınırı doluydu (<c>total_limit</c>).</summary>
    TotalLimit,

    /// <summary>Uzak adres bölümünün bağlantı sınırı doluydu (<c>address_limit</c>).</summary>
    AddressLimit,
}
