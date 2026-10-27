using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AiConvertor.Gateway.Snapshots;

/// <summary>
/// Etkin snapshot'ı tutar ve tek bir referans değişimiyle takas eder (MR-14). İstek yolu <see cref="Current"/>'ı bir
/// kez okur ve isteği o referansla tamamlar; takas, uçuştaki istekleri etkilemez. Referans değişiminden önce takas öncesi
/// kanca, sonra kayıtlı <see cref="ISnapshotObserver"/>'lar çağrılır.
/// </summary>
internal sealed partial class SnapshotHolder : IGatewayStatus
{
    private readonly ISnapshotObserver[] _observers;
    private readonly Action<CompiledSnapshot>? _beforeSwap;
    private readonly ILogger _logger;

    // Takaslar sıralanır: kanca ve gözlemciler takasları sırasıyla görür. Kanca çağrılırken Current önceki, gözlemci
    // çağrılırken verilen snapshot'tır. Takas seyrektir; istek yolu bu kilide dokunmaz.
    private readonly Lock _swapLock = new();

    private CompiledSnapshot? _current;
    private long _reloadCount;
    private string? _lastRejectedCode;

    // Her durum değişikliğinde yenisiyle değiştirilip tamamlanan tek sinyal. Devamlar eşzamansız çalışır; takası ya da
    // yükleme bildirimini yapan iş parçacığı bekleyenlerin kodunu çalıştırmaz.
    private TaskCompletionSource _changed = NewSignal();

    /// <summary>Gözlemcisiz tutucu (testler).</summary>
    public SnapshotHolder()
        : this([], NullLogger<SnapshotHolder>.Instance)
    {
    }

    /// <summary>Gözlemciler verilen sırayla çağrılır (DI kayıt sırası).</summary>
    public SnapshotHolder(IEnumerable<ISnapshotObserver> observers, ILogger<SnapshotHolder> logger)
        : this(observers, beforeSwap: null, logger)
    {
    }

    /// <summary>
    /// Gözlemciler verilen sırayla çağrılır (DI kayıt sırası). <paramref name="beforeSwap"/> her takasta referans
    /// değişiminden önce, yeni snapshot'la çağrılır (5G-8); takasla birlikte yürürlüğe girmesi gereken durum (Outbound
    /// kuralları) böylece yeni snapshot'ı gören her okuyucuya hazırdır.
    /// </summary>
    public SnapshotHolder(IEnumerable<ISnapshotObserver> observers, Action<CompiledSnapshot>? beforeSwap,
        ILogger<SnapshotHolder> logger)
    {
        ArgumentNullException.ThrowIfNull(observers);
        ArgumentNullException.ThrowIfNull(logger);
        _observers = [.. observers];
        _beforeSwap = beforeSwap;
        _logger = logger;
    }

    public CompiledSnapshot? Current => Volatile.Read(ref _current);

    public long? CurrentRevision => Current?.Revision;

    public long ReloadCount => Interlocked.Read(ref _reloadCount);

    public string? LastRejectedCode => Volatile.Read(ref _lastRejectedCode);

    /// <summary>
    /// Takas öncesi kancayı çağırır, <paramref name="next"/>'i etkinleştirir, ardından gözlemcileri kayıt sırasıyla ve
    /// senkron çağırır. Kanca istisnası takası durdurur ve buradan yayılır (fail-closed): <see cref="Current"/> ve
    /// gözlemciler değişmez. Gözlemci istisnası takası geri almaz ve sonraki gözlemcileri durdurmaz. İki durumda da
    /// Critical log yazılır.
    /// </summary>
    public void Swap(CompiledSnapshot next)
    {
        ArgumentNullException.ThrowIfNull(next);
        lock (_swapLock)
        {
            if (_beforeSwap is not null)
            {
                try
                {
                    _beforeSwap(next);
                }
                catch (Exception ex)
                {
                    // İstisna nesnesi ve mesajı yazılmaz: mesaj yapılandırma değeri ya da secret taşıyabilir (MR-11).
                    LogBeforeSwapFailed(_logger, next.Revision, ex.GetType().FullName ?? ex.GetType().Name);
                    throw;
                }
            }

            Interlocked.Exchange(ref _current, next);
            foreach (var observer in _observers)
            {
                try
                {
                    observer.OnSwapped(next);
                }
                catch (Exception ex)
                {
                    // İstisna nesnesi ve mesajı yazılmaz: mesaj yapılandırma değeri ya da secret taşıyabilir (MR-11).
                    LogObserverFailed(_logger, observer.GetType().FullName ?? observer.GetType().Name, next.Revision,
                        ex.GetType().FullName ?? ex.GetType().Name);
                }
            }
        }

        Signal();
    }

    /// <summary>Tamamlanan bir yükleme denemesini kaydeder; iptal edilen denemeler bildirilmez.</summary>
    public void ReportReload(SnapshotLoadResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        switch (result.Status)
        {
            case SnapshotLoadStatus.Applied:
                Volatile.Write(ref _lastRejectedCode, null);
                break;
            case SnapshotLoadStatus.Rejected:
                Volatile.Write(ref _lastRejectedCode, result.Errors.Count > 0 ? result.Errors[0].Code : null);
                break;
        }

        // Sayaç koddan sonra artar: sayacı bekleyen, o denemenin kodunu görür.
        Interlocked.Increment(ref _reloadCount);
        Signal();
    }

    public async Task WaitForRevisionAsync(long revision, CancellationToken cancellationToken)
    {
        while (true)
        {
            // Sinyal koşuldan önce alınır: denetimden sonra gelen değişiklik bu sinyali tamamlar ve kaçırılmaz.
            var signal = Volatile.Read(ref _changed);
            if (CurrentRevision == revision)
            {
                return;
            }

            await signal.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task WaitForReloadCountAsync(long count, CancellationToken cancellationToken)
    {
        while (true)
        {
            var signal = Volatile.Read(ref _changed);
            if (ReloadCount >= count)
            {
                return;
            }

            await signal.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private void Signal() => Interlocked.Exchange(ref _changed, NewSignal()).TrySetResult();

    [LoggerMessage(Level = LogLevel.Critical,
        Message = "Snapshot observer {Observer} failed after revision {Revision} was activated ({ExceptionType}).")]
    private static partial void LogObserverFailed(ILogger logger, string observer, long revision, string exceptionType);

    [LoggerMessage(Level = LogLevel.Critical,
        Message = "Pre-swap hook failed for revision {Revision}; the snapshot was not activated ({ExceptionType}).")]
    private static partial void LogBeforeSwapFailed(ILogger logger, long revision, string exceptionType);
}
