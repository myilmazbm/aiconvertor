using System.Diagnostics.Metrics;

namespace AiConvertor.Agent;

/// <summary>
/// Agent'ın metrikleri (Meter <c>AiConvertor.Agent</c>; MR-15 yenileme alarmı ve taşıma hatasının alt nedeni (K-035),
/// senkron bağlantısı, sayaç turu, log gönderimi, döngü hatası, kimlik kümesi nesli ve reddi). Fabrika verilmişse Meter
/// ondan alınır ve fabrikanındır; verilmemişse Agent kendi Meter'ını kurar ve <see cref="Dispose"/> onu kapatır.
/// </summary>
internal sealed class AgentMetrics : IDisposable
{
    internal const string MeterName = "AiConvertor.Agent";
    internal const string RenewalFailuresName = "aiconvertor.agent.certificate.renewal_failures";
    internal const string RemainingName = "aiconvertor.agent.certificate.remaining";
    internal const string SyncConnectedName = "aiconvertor.agent.sync.connected";
    internal const string CounterRoundsName = "aiconvertor.agent.counters.rounds";
    internal const string LoopFaultedName = "aiconvertor.agent.loops.faulted";
    internal const string IdentityGenerationName = "aiconvertor.agent.identity.generation";
    internal const string IdentityRejectedName = "aiconvertor.agent.identity.rejected";
    internal const string LogRoundsName = "aiconvertor.agent.logs.rounds";
    internal const string LogRecordsName = "aiconvertor.agent.logs.records";

    /// <summary>
    /// Sayaç turu ve log gönderimi sayaçlarının etiketi; değeri <c>idle</c>, <c>sent</c>, <c>rejected</c> ya da
    /// <c>failed</c> (log kayıt sayacında yalnız <c>sent</c> ve <c>rejected</c>).
    /// </summary>
    internal const string ResultTag = "result";

    /// <summary>
    /// Döngü hatası sayacının etiketi; değeri <c>renewal</c>, <c>sync</c>, <c>report</c>, <c>counters</c> ya da
    /// <c>logs</c>.
    /// </summary>
    internal const string LoopTag = "loop";

    /// <summary>
    /// Yenileme hatası sayacının etiketi; yalnız taşıma hatasında vardır ve değeri alt nedendir: <c>connect</c>,
    /// <c>tls</c>, <c>timeout</c>, <c>reset</c> ya da <c>other</c> (K-035).
    /// </summary>
    internal const string ReasonTag = "reason";

    private readonly bool _ownsMeter;
    private readonly Counter<long> _renewalFailures;
    private readonly Counter<long> _counterRounds;
    private readonly Counter<long> _loopsFaulted;
    private readonly Counter<long> _logRounds;
    private readonly Counter<long> _logRecords;
    private int _syncConnected;
    private long _identityGeneration;
    private int _identityRejected;

    /// <param name="meterFactory">Host'un fabrikası; null ise Meter burada kurulur.</param>
    /// <param name="timeProvider">Kalan sürenin saati.</param>
    /// <param name="notAfter">Güncel kimliğin sertifika bitişi; kimlik yoksa null (gösterge ölçüm üretmez).</param>
    internal AgentMetrics(IMeterFactory? meterFactory, TimeProvider timeProvider, Func<DateTimeOffset?> notAfter)
    {
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentNullException.ThrowIfNull(notAfter);
        _ownsMeter = meterFactory is null;
        Meter = meterFactory?.Create(MeterName) ?? new Meter(MeterName);
        _renewalFailures = Meter.CreateCounter<long>(RenewalFailuresName,
            description: "Failed worker certificate renewal attempts; transport failures are tagged by reason (connect, "
                + "tls, timeout, reset, other).");
        Meter.CreateObservableGauge(RemainingName, () => Remaining(notAfter(), timeProvider.GetUtcNow()), unit: "s",
            description: "Seconds until the worker certificate expires.");
        Meter.CreateObservableGauge(SyncConnectedName, () => Volatile.Read(ref _syncConnected),
            description: "1 while the worker is connected to the control plane sync channel, otherwise 0.");
        _counterRounds = Meter.CreateCounter<long>(CounterRoundsName,
            description: "Completed counter exchange rounds, tagged by result (idle, sent, rejected, failed).");
        _loopsFaulted = Meter.CreateCounter<long>(LoopFaultedName,
            description: "Agent session loops that ended with an unexpected exception; the loop restarts after a backoff "
                + "delay. Tagged by loop (renewal, sync, report, counters).");
        Meter.CreateObservableGauge(IdentityGenerationName, () => Volatile.Read(ref _identityGeneration),
            description: "Generation of the identity set applied on the worker; 0 while none is applied.");
        Meter.CreateObservableGauge(IdentityRejectedName, () => Volatile.Read(ref _identityRejected),
            description: "1 while the last fetched identity set generation was rejected and none was applied since, "
                + "otherwise 0.");
        _logRounds = Meter.CreateCounter<long>(LogRoundsName,
            description: "Completed traffic log send rounds, tagged by result (idle, sent, rejected, failed).");
        _logRecords = Meter.CreateCounter<long>(LogRecordsName, unit: "{record}",
            description: "Traffic log records accepted by the control plane or dropped by a permanent rejection, tagged by "
                + "result (sent, rejected).");
    }

    /// <summary>Agent'ın Meter'ı; testler dinleyiciyi bu örneğe göre süzer.</summary>
    internal Meter Meter { get; }

    /// <summary>
    /// Senkron bağlantı göstergesinin güncel değeri: bağlıyken 1, değilse 0. Yalnız
    /// <see cref="Sync.SyncConnectionState"/> yazar: gösterge bağlantı olaylarıyla ve dönemin iptaliyle aynı kilittedir.
    /// </summary>
    internal int SyncConnected
    {
        get => Volatile.Read(ref _syncConnected);
        set => Volatile.Write(ref _syncConnected, value);
    }

    /// <summary>Kimlik kümesi nesli göstergesinin güncel değeri: uygulanan nesil, yoksa 0.</summary>
    internal long IdentityGeneration => Volatile.Read(ref _identityGeneration);

    /// <summary>Kimlik kümesi ret göstergesinin güncel değeri: 1 ya da 0.</summary>
    internal int IdentityRejected => Volatile.Read(ref _identityRejected);

    /// <summary>Yenileme hatası sayacını etiketsiz bir artırır (taşıma dışı hata).</summary>
    internal void RenewalFailed() => _renewalFailures.Add(1);

    /// <summary>Taşıma hatalı yenilemeyi alt nedeniyle (<see cref="ReasonTag"/>) bir artırır (K-035).</summary>
    internal void RenewalFailed(string reason) =>
        _renewalFailures.Add(1, new KeyValuePair<string, object?>(ReasonTag, reason));

    /// <summary>Uygulanan kimlik nesli göstergesini ayarlar; uygulanan küme yoksa 0.</summary>
    internal void SetIdentityGeneration(long generation) => Volatile.Write(ref _identityGeneration, generation);

    /// <summary>Kimlik kümesi ret göstergesini ayarlar.</summary>
    internal void SetIdentityRejected(bool rejected) => Volatile.Write(ref _identityRejected, rejected ? 1 : 0);

    /// <summary>Biten bir sayaç turunu <paramref name="result"/> etiketiyle sayar.</summary>
    internal void CounterRoundCompleted(string result) =>
        _counterRounds.Add(1, new KeyValuePair<string, object?>(ResultTag, result));

    /// <summary>Biten bir log gönderim turunu <paramref name="result"/> etiketiyle sayar.</summary>
    internal void LogRoundCompleted(string result) =>
        _logRounds.Add(1, new KeyValuePair<string, object?>(ResultTag, result));

    /// <summary><paramref name="count"/> log kaydını <paramref name="result"/> (<c>sent</c>, <c>rejected</c>) etiketiyle sayar.</summary>
    internal void LogRecordsCompleted(string result, int count) =>
        _logRecords.Add(count, new KeyValuePair<string, object?>(ResultTag, result));

    /// <summary>Beklenmeyen bir istisnayla biten oturum döngüsünü <paramref name="loop"/> etiketiyle sayar.</summary>
    internal void LoopFaulted(string loop) => _loopsFaulted.Add(1, new KeyValuePair<string, object?>(LoopTag, loop));

    public void Dispose()
    {
        if (_ownsMeter)
        {
            Meter.Dispose();
        }
    }

    // Süresi dolmuş sertifikada 0; kimlik yoksa ölçüm yoktur.
    internal static IEnumerable<Measurement<double>> Remaining(DateTimeOffset? notAfter, DateTimeOffset now) =>
        notAfter is { } end ? [new Measurement<double>(Math.Max(0, (end - now).TotalSeconds))] : [];
}
