using AiConvertor.Core.Sync;

namespace AiConvertor.Gateway.Tracing;

/// <summary>Span türü; adlar <see cref="TrafficLogRules.SpanKinds"/>'tadır.</summary>
internal enum TraceSpanKind : byte
{
    RequestPolicy = 0,
    BackendRequestPolicy = 1,
    Upstream = 2,
    ResponsePolicy = 3,
    ErrorPolicy = 4,
}

/// <summary>Span sonucu; adlar <see cref="TrafficLogRules.SpanOutcomes"/>'tadır.</summary>
internal enum TraceOutcome : byte
{
    Continue = 0,
    Rejected = 1,
    Failed = 2,
    Skipped = 3,
    Completed = 4,
}

/// <summary>Atlama nedeni; adlar <see cref="TrafficLogRules.SkipReasons"/>'tadır.</summary>
internal enum TraceSkipReason : byte
{
    None = 0,
    RejectedEarlier = 1,
    RequestFailed = 2,
}

/// <summary>
/// İzlenen bir isteğin iz kaydı (K-036 (e); docs/gozlemlenebilirlik.md "İzleme"). Yalnız izlenen istekte kurulur
/// (<see cref="TracingState.TryStart"/>) ve trafik logu kaydıyla taşınır. Span'ler yazım sırasıyla tutulur; en çok
/// <see cref="SyncProtocol.MaxTraceSpans"/> span yazılır, fazlası yazılmaz ve <see cref="Truncated"/> true olur.
/// </summary>
/// <remarks>
/// Zaman damgaları <see cref="TimeProvider.GetTimestamp"/>'tandır; mikro saniyeye çevirme istek yolunun dışında,
/// <see cref="ToMessage"/>'dadır. Yazım tek iş parçacığındadır: hattın aşamaları sırayla çalışır ve kayıt yalnız istek
/// bittikten sonra kuyruğa girer. İz yalnız kapalı küme alanları taşır: başlık, sorgu, gövde ve politika config'i
/// yoktur (MR-11).
/// </remarks>
internal sealed class RequestTrace
{
    // Tipik zincir birkaç politikadır; liste yalnız gerekirse 128'e dek büyür.
    private const int InitialCapacity = 16;

    private readonly TimeProvider _time;
    private readonly List<Span> _spans = new(InitialCapacity);
    private long _upstreamStart;
    private UpstreamPhase _upstream;

    public RequestTrace(TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(time);
        _time = time;
        StartTimestamp = time.GetTimestamp();
    }

    private enum UpstreamPhase : byte
    {
        None = 0,
        Started = 1,
        Sent = 2,
        Ended = 3,
    }

    /// <summary>İzin başladığı an; span başlangıçları buna görelidir.</summary>
    public long StartTimestamp { get; }

    /// <summary>Span sınırı aşıldı ve fazlası yazılmadı.</summary>
    public bool Truncated { get; private set; }

    /// <summary>Yazılan span sayısı.</summary>
    public int Count => _spans.Count;

    /// <summary>İzin saatinin şimdiki zaman damgası.</summary>
    public long Timestamp() => _time.GetTimestamp();

    /// <summary>
    /// Bir span ekler; sınır doluysa yazmaz ve <see cref="Truncated"/>'ı true yapar. <paramref name="attempt"/> ≤ 0 ise
    /// span deneme numarası taşımaz.
    /// </summary>
    public void Add(TraceSpanKind kind, string? policyId, string? policyType, long start, long end,
        TraceOutcome outcome, TraceSkipReason skipReason = TraceSkipReason.None, int attempt = 0)
    {
        if (_spans.Count >= SyncProtocol.MaxTraceSpans)
        {
            Truncated = true;
            return;
        }

        _spans.Add(new Span(kind, policyId, policyType, start, end, outcome, skipReason, attempt));
    }

    /// <summary>
    /// Upstream span'ini başlatır: ilk denemenin başında çağrılır; sonraki çağrılar etkisizdir.
    /// </summary>
    public void StartUpstream()
    {
        if (_upstream == UpstreamPhase.None)
        {
            (_upstreamStart, _upstream) = (Timestamp(), UpstreamPhase.Started);
        }
    }

    /// <summary>
    /// Backend isteği upstream'e verildi (backend isteği aşaması geçti). Yalnız bundan sonra upstream span'i yazılır:
    /// isteği upstream'e ulaşmayan istekte span yoktur.
    /// </summary>
    public void MarkUpstreamSent()
    {
        if (_upstream == UpstreamPhase.Started)
        {
            _upstream = UpstreamPhase.Sent;
        }
    }

    /// <summary>
    /// Upstream span'ini şimdiki anla bitirir ve yazar: <paramref name="completed"/> ise <c>completed</c>, değilse
    /// <c>failed</c>. İstek başına tek span yazılır; istek upstream'e verilmediyse ya da span yazıldıysa etkisizdir.
    /// </summary>
    /// <param name="attempts">Toplam deneme sayısı.</param>
    /// <param name="completed">Son yanıtın başlıkları kabul edildi.</param>
    public void EndUpstream(int attempts, bool completed)
    {
        if (_upstream != UpstreamPhase.Sent)
        {
            return;
        }

        _upstream = UpstreamPhase.Ended;
        Add(TraceSpanKind.Upstream, null, null, _upstreamStart, Timestamp(),
            completed ? TraceOutcome.Completed : TraceOutcome.Failed, attempt: attempts);
    }

    /// <summary>İzi log sözleşmesinin mesajına çevirir; istek yolunun dışında çağrılır.</summary>
    public TraceMessage ToMessage()
    {
        var spans = new TraceSpanMessage[_spans.Count];
        for (var i = 0; i < spans.Length; i++)
        {
            var span = _spans[i];
            spans[i] = new TraceSpanMessage
            {
                Kind = TrafficLogRules.SpanKinds[(int)span.Kind],
                PolicyId = span.PolicyId,
                PolicyType = span.PolicyType,
                StartMicroseconds = Microseconds(StartTimestamp, span.Start),
                DurationMicroseconds = Microseconds(span.Start, span.End),
                Outcome = TrafficLogRules.SpanOutcomes[(int)span.Outcome],
                SkipReason = span.SkipReason == TraceSkipReason.None
                    ? null
                    : TrafficLogRules.SkipReasons[(int)span.SkipReason - 1],
                Attempts = span.Attempt > 0 ? span.Attempt : null,
            };
        }

        return new TraceMessage { Spans = spans, Truncated = Truncated };
    }

    public override string ToString() => nameof(RequestTrace);

    // Saat monotondur; kayıt kuralı (≥ 0) yine de korunur.
    private long Microseconds(long from, long to) =>
        Math.Max(0, _time.GetElapsedTime(from, to).Ticks / TimeSpan.TicksPerMicrosecond);

    private readonly record struct Span(TraceSpanKind Kind, string? PolicyId, string? PolicyType, long Start,
        long End, TraceOutcome Outcome, TraceSkipReason SkipReason, int Attempt);
}
