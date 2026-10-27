using System.Collections.Frozen;
using System.Diagnostics.Metrics;
using AiConvertor.Api.Contracts.Workers;
using AiConvertor.ControlPlane.Configuration;
using AiConvertor.ControlPlane.Consumers;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Hosting;
using AiConvertor.ControlPlane.Sync;
using AiConvertor.Storage;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Workers;

/// <summary>
/// Kayıtlı Worker'ların durum göstergesi (MR-11, MR-14): başlangıçta ve her <see cref="Interval"/>'de (TimeProvider) tek
/// bir okuma işleminde ortamlar, etkin revizyon, kimlik nesli ve Worker belgeleri okunur (<c>listWorkers</c>'ın okuması)
/// ve her Worker <see cref="WorkerStatusTracker.Evaluate"/> ile değerlendirilir. (ortam, durum) sayıları değişmez bir
/// sözlükte tek başvuruyla tutulur; <see cref="WorkersName"/> göstergesi yalnız bu başvuruyu okur, depoya inmez. Her
/// ortam iki durumla da yazılır (sayı 0 olabilir); rapor vermemiş Worker <c>degraded</c>'dır. Değer en çok bir dönem
/// eskidir.
/// </summary>
/// <remarks>
/// Okuma hatası istisna tipini taşıyan, içeriksiz bir Warning yazar ve önceki sayılar kalır. <see cref="Checks"/>
/// tamamlanan denetimleri (başarısız olanlar dahil) sayar; testlerin eşitleme noktasıdır.
/// </remarks>
internal sealed partial class WorkerStatusGauge : BackgroundService
{
    internal const string WorkersName = "aiconvertor.controlplane.workers";
    internal const string EnvironmentTag = "environment";
    internal const string StateTag = "state";

    /// <summary>Denetimin dönemi.</summary>
    internal static readonly TimeSpan Interval = TimeSpan.FromSeconds(15);

    private readonly IConfigStore _store;
    private readonly EnvironmentRevisions _revisions;
    private readonly WorkerStatusTracker _tracker;
    private readonly TimeProvider _time;
    private readonly ILogger<WorkerStatusGauge> _logger;
    private FrozenDictionary<(string Environment, string State), int> _counts =
        FrozenDictionary<(string Environment, string State), int>.Empty;

    private int _checks;

    public WorkerStatusGauge(IConfigStore store, EnvironmentRevisions revisions, WorkerStatusTracker tracker,
        TimeProvider time, IMeterFactory meterFactory, ILogger<WorkerStatusGauge> logger)
    {
        ArgumentNullException.ThrowIfNull(meterFactory);
        _store = store;
        _revisions = revisions;
        _tracker = tracker;
        _time = time;
        _logger = logger;
        meterFactory.Create(ControlPlaneMeter.Name).CreateObservableGauge(WorkersName, Observe, "{worker}",
            "Registered workers of an environment by state (in_sync or degraded; a worker that never reported is "
            + "degraded), refreshed every 15 seconds.");
    }

    /// <summary>Tamamlanan denetim sayısı (başarısız olanlar dahil).</summary>
    internal int Checks => Volatile.Read(ref _checks);

    /// <summary>Sayıları bir kez yeniler. Okuma hatası yutulur ve loglanır; iptal çağırana çıkar.</summary>
    internal async Task CheckAsync(CancellationToken ct)
    {
        try
        {
            var environments = new List<(string Name, long Active, long Identity, List<string> Workers)>();
            await using (var read = await _store.BeginAsync(StoreAccess.Read, ct))
            {
                foreach (var environment in await read.ListDocumentsAsync(DocumentKinds.Environment, "", ct))
                {
                    var name = environment.Id;
                    var active = await _revisions.GetActiveAsync(read, name, ct);
                    var identity = await IdentityGenerations.ReadAsync(read, name, ct);
                    var workers = await read.ListDocumentsAsync(DocumentKinds.Worker, name, ct);
                    environments.Add((name, active, identity, [.. workers.Select(worker => worker.Id)]));
                }
            }

            var now = _time.GetUtcNow();
            var counts = new Dictionary<(string Environment, string State), int>();
            foreach (var (name, active, identity, workers) in environments)
            {
                var inSync = workers.Count(worker => string.Equals(WorkerStatusTracker.Evaluate(
                    _tracker.Get(name, worker), active, identity, now).Status, WorkerStatuses.InSync,
                    StringComparison.Ordinal));
                counts[(name, WorkerStatuses.InSync)] = inSync;
                counts[(name, WorkerStatuses.Degraded)] = workers.Count - inSync;
            }

            Volatile.Write(ref _counts, counts.ToFrozenDictionary());
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            // Mesaj içerik taşıyabilir; yalnız tip yazılır.
            LogCheckFailed(_logger, ex.GetType().FullName);
        }

        Interlocked.Increment(ref _checks);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(Interval, _time);
        do
        {
            await CheckAsync(stoppingToken);
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    private IEnumerable<Measurement<int>> Observe()
    {
        var counts = Volatile.Read(ref _counts);
        var measurements = new Measurement<int>[counts.Count];
        var i = 0;
        foreach (var ((environment, state), count) in counts)
        {
            measurements[i++] = new Measurement<int>(count, new KeyValuePair<string, object?>(EnvironmentTag, environment),
                new KeyValuePair<string, object?>(StateTag, state));
        }

        return measurements;
    }

    [LoggerMessage(EventId = 1, EventName = "WorkerStatusCheckFailed", Level = LogLevel.Warning,
        Message = "The worker status gauge could not be refreshed ({ExceptionType}); the previous counts are kept.")]
    private static partial void LogCheckFailed(ILogger logger, string? exceptionType);
}
