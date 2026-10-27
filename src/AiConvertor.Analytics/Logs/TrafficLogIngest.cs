using System.Diagnostics.Metrics;
using AiConvertor.Core.Sync;

namespace AiConvertor.Analytics.Logs;

/// <summary><see cref="TrafficLogIngest.IngestAsync"/>'in sonucu.</summary>
public enum LogIngestOutcome
{
    /// <summary>Batch işlendi: kurala uyan kayıtlar yazıldı, uymayanlar atlandı ve sayıldı.</summary>
    Written = 0,

    /// <summary>Yapısal ihlal (<see cref="TrafficLogRules.IsValidBatch"/>); hiçbir kayıt yazılmadı.</summary>
    InvalidBatch = 1,
}

/// <summary>
/// Log alımının kuralları (docs/senkron-protokolu.md "Log gönderimi", K-036 (b), (h)): yapısal kural, kayıt kuralı ve CP
/// saatine bağlı pencere. Kurala ya da pencereye uymayan kayıt yalnız kendisi atlanır; kalanlar tek
/// <see cref="ITrafficLogStore.WriteAsync"/> çağrısıyla yazılır. Ortam ve Worker çağırandan (Worker sertifikasından)
/// gelir; batch ortam taşımaz (MR-4).
/// </summary>
/// <remarks>
/// Sayaçlar yalnız yazım başarılıysa artar: depo hatasında Agent batch'i yeniden gönderir ve atlanan kayıt iki kez
/// sayılmaz. Depo istisnası (<see cref="LogStoreUnavailableException"/>, iptal) çağırana geçer.
/// </remarks>
public sealed class TrafficLogIngest
{
    /// <summary>Analytics modülünün Meter adı.</summary>
    public const string MeterName = "AiConvertor.Analytics";

    internal const string IngestedName = "aiconvertor.analytics.logs.ingested";
    internal const string SkippedName = "aiconvertor.analytics.logs.skipped";
    internal const string ReasonTag = "reason";
    internal const string InvalidReason = "invalid";
    internal const string ClockReason = "clock";

    private readonly ITrafficLogStore _store;
    private readonly TimeProvider _time;
    private readonly Counter<long> _ingested;
    private readonly Counter<long> _skipped;

    /// <summary>Alımı kurar; Meter <see cref="MeterName"/> verilen fabrikayla kurulur ve ömrü fabrikanındır.</summary>
    public TrafficLogIngest(ITrafficLogStore store, TimeProvider time, IMeterFactory meters)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(meters);
        _store = store;
        _time = time;
        var meter = meters.Create(MeterName);
        _ingested = meter.CreateCounter<long>(IngestedName, "{record}", "Traffic log records written to the log store.");
        _skipped = meter.CreateCounter<long>(SkippedName, "{record}",
            "Traffic log records skipped at ingestion because they broke the record rule or the clock window.");
    }

    /// <summary>
    /// Batch'i işler. <see cref="TrafficLogRules.IsValidBatch"/> false ise <see cref="LogIngestOutcome.InvalidBatch"/>
    /// döner ve depoya dokunulmaz. Her kayıt için sırayla: <see cref="TrafficLogRules.IsValidRecord"/> false ise
    /// <c>invalid</c>; <c>at</c> <c>şimdi − MaxLogRecordAge</c>'den eski ya da <c>şimdi + MaxLogClockSkew</c>'den
    /// ileriyse <c>clock</c> nedeniyle atlanır. Pencere sınırları dahildir.
    /// </summary>
    /// <exception cref="ArgumentException">Boş ortam ya da Worker kimliği.</exception>
    /// <exception cref="ArgumentNullException"><paramref name="batch"/> null.</exception>
    /// <exception cref="LogStoreUnavailableException">Depo erişilemez, dolu ya da meşgul.</exception>
    public async Task<LogIngestOutcome> IngestAsync(string environment, string workerId, TrafficLogBatch batch,
        CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrEmpty(environment);
        ArgumentException.ThrowIfNullOrEmpty(workerId);
        ArgumentNullException.ThrowIfNull(batch);
        if (!TrafficLogRules.IsValidBatch(batch))
        {
            return LogIngestOutcome.InvalidBatch;
        }

        var now = _time.GetUtcNow();
        var oldest = now - SyncProtocol.MaxLogRecordAge;
        var newest = now + SyncProtocol.MaxLogClockSkew;
        var records = batch.Records;
        var accepted = new List<TrafficLogMessage>(records.Count);
        long invalid = 0;
        long clock = 0;
        foreach (var record in records)
        {
            if (!TrafficLogRules.IsValidRecord(record))
            {
                invalid++;
                continue;
            }

            // Kayıt kuralı at'i DateTimeOffset aralığında tutar; dönüşüm fırlatmaz.
            var at = DateTimeOffset.FromUnixTimeMilliseconds(record.At);
            if (at < oldest || at > newest)
            {
                clock++;
                continue;
            }

            accepted.Add(record);
        }

        if (accepted.Count > 0)
        {
            await _store.WriteAsync(environment, workerId, accepted, ct).ConfigureAwait(false);
            _ingested.Add(accepted.Count);
        }

        Skip(invalid, InvalidReason);
        Skip(clock, ClockReason);
        return LogIngestOutcome.Written;
    }

    private void Skip(long count, string reason)
    {
        if (count > 0)
        {
            _skipped.Add(count, new KeyValuePair<string, object?>(ReasonTag, reason));
        }
    }
}
