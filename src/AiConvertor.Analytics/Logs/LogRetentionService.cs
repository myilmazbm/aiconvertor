using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AiConvertor.Analytics.Logs;

/// <summary>
/// Log deposunun saklama budaması (K-036 (d); docs/gozlemlenebilirlik.md "Log deposu"): başlangıçtan
/// <see cref="TrafficLogStoreOptions.PruneInterval"/> sonra ve her dönemde (TimeProvider) <c>at</c>'i
/// <c>şimdi − RetentionDays</c>'ten eski kayıtları siler. Veritabanı dosyası hiç oluşmamışsa depoyu açmaz; log deposu
/// tembel açılır (MR-8). Hata istisna tipiyle, içeriksiz loglanır ve sonraki turda yinelenir.
/// </summary>
/// <remarks><see cref="Runs"/> tamamlanan turları (başarısız olanlar dahil) sayar; testlerin eşitleme noktasıdır.</remarks>
internal sealed partial class LogRetentionService : BackgroundService
{
    private readonly ITrafficLogStore _store;
    private readonly TrafficLogStoreOptions _options;
    private readonly TimeProvider _time;
    private readonly ILogger<LogRetentionService> _logger;
    private int _runs;

    public LogRetentionService(ITrafficLogStore store, TrafficLogStoreOptions options, TimeProvider time,
        ILogger<LogRetentionService> logger)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(logger);
        _store = store;
        _options = options;
        _time = time;
        _logger = logger;
    }

    /// <summary>Tamamlanan tur sayısı (başarısız olanlar dahil).</summary>
    internal int Runs => Volatile.Read(ref _runs);

    /// <summary>Bir budama turu. Hata yutulur ve loglanır; iptal çağırana çıkar.</summary>
    internal async Task RunOnceAsync(CancellationToken ct)
    {
        try
        {
            // Dosya yoksa depo hiç kullanılmamıştır; budama onu oluşturmaz.
            if (File.Exists(_options.DatabasePath))
            {
                await _store.PruneAsync(_time.GetUtcNow().AddDays(-_options.RetentionDays), ct).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            // İleti yol ya da SQL taşıyabilir; yalnız tip yazılır.
            LogPruneFailed(_logger, ex.GetType().FullName);
        }

        Interlocked.Increment(ref _runs);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(_options.PruneInterval, _time);
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
        {
            await RunOnceAsync(stoppingToken).ConfigureAwait(false);
        }
    }

    [LoggerMessage(EventId = 1, EventName = "LogRetentionPruneFailed", Level = LogLevel.Warning,
        Message = "Pruning the log store failed ({ExceptionType}); it is retried at the next interval.")]
    private static partial void LogPruneFailed(ILogger logger, string? exceptionType);
}
