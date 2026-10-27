using System.Runtime.InteropServices;
using AiConvertor.Agent.Channel;
using AiConvertor.Agent.Identity;
using AiConvertor.Agent.State;
using AiConvertor.Core.Security;
using AiConvertor.Core.Sync;

namespace AiConvertor.Agent.Sync;

/// <summary>
/// Kimlik kümesi senkronu (FR-10.11, MR-1, MR-2, MR-4; docs/senkron-protokolu.md "Ajan: kimlik kümesi"). Olay akışında
/// ya da uzun yoklamada gelen <c>identity</c> satırının neslini işler: kümeyi çeker (uygulanan nesil varsa
/// <c>If-None-Match</c> ile), <see cref="IIdentityActivator"/> ile etkinleştirir ve uygulananı <c>identity-set.bin</c>'e
/// şifreli yazar. Çekme hatası revizyon senkronunu durdurmaz: nesil bekleyen nesil olur ve
/// <see cref="Backoff.IdentityRetryDelay(int)"/> sonra yeniden denenir (<see cref="RetryIfDueAsync"/>). İş parçacığı
/// güvenli değildir: senkron döngüsü çağırır; rapor alanları başka iş parçacığından okunabilir.
/// </summary>
/// <param name="channel">Kimliğin CA'sına sabitlenmiş kanal.</param>
/// <param name="activator">Kimlik kümesi etkinleştirme portu.</param>
/// <param name="store">Yerel durum; uygulanan küme buraya yazılır.</param>
/// <param name="events">Olaylar.</param>
/// <param name="metrics">Ret göstergesi.</param>
/// <param name="timeProvider">İstek süresi ve yeniden deneme anı.</param>
/// <param name="environment">Kimliğin ortamı; küme bu ortam için etkinleştirilir (MR-4).</param>
/// <param name="applied">Uygulanan (ortam, nesil) çifti.</param>
/// <param name="setApplied">Etkinleştirmeden sonra çifti günceller.</param>
/// <param name="reportNow">Applied ya da Rejected'tan hemen sonra rapor ister.</param>
internal sealed class IdentitySync(
    ControlPlaneChannel channel, IIdentityActivator activator, AgentStateStore store, AgentEvents events,
    AgentMetrics metrics, TimeProvider timeProvider, string environment, Func<IdentitySetIdentity?> applied,
    Action<IdentitySetIdentity> setApplied, Action reportNow)
{
    private readonly IdentitySetFetcher _fetcher = new(channel, timeProvider);
    private RejectedIdentitySet? _rejected;
    private long? _pending;
    private int _failures;
    private DateTimeOffset _retryAt;

    /// <summary>Rapordaki <c>applied_identity_generation</c>: uygulanan çiftin ortamı kimliğinkiyle aynıysa nesli, aksi null.</summary>
    internal long? AppliedGeneration => applied() is { } pair
                                        && string.Equals(pair.Environment, environment, StringComparison.Ordinal)
        ? pair.Generation
        : null;

    /// <summary>Bağlanırken gönderilen <c>identity_since</c>: uygulanan nesil (aynı ortamda), aksi 0.</summary>
    internal long Since => AppliedGeneration ?? 0;

    /// <summary>Son reddedilen nesil ve kodu; ret yoksa null.</summary>
    internal RejectedIdentitySet? Rejected => Volatile.Read(ref _rejected);

    /// <summary>Yeniden denenecek nesil; yoksa null.</summary>
    internal long? Pending => _pending;

    /// <summary>Bekleyen neslin yeniden deneneceği an; bekleyen nesil yoksa anlamsızdır.</summary>
    internal DateTimeOffset RetryAt => _retryAt;

    /// <summary>
    /// Açılış (MR-2): yerel kümenin ortamı kimliğin ortamıyla aynıysa küme sınırlı açılır ve etkinleştirilir. Applied ya da
    /// Unchanged <see cref="AgentEvents.LocalIdentitySetActivated"/> üretir ve uygulanan çifti döndürür; Rejected
    /// <see cref="AgentEvents.LocalIdentitySetRejected"/> üretir. Ortam farklıysa ya da kimlik yoksa
    /// <c>identity_set_mismatch</c>, gzip bozuk ya da sınırı aşıyorsa <c>identity_set</c> nedeniyle
    /// <see cref="AgentEvents.LocalStateUnreadable"/> üretilir. Uygulanan çift yoksa null döner.
    /// </summary>
    internal static IdentitySetIdentity? ActivateLocal(
        IIdentityActivator localActivator, IdentitySetFile file, string? identityEnvironment, AgentEvents localEvents)
    {
        if (!string.Equals(file.Environment, identityEnvironment, StringComparison.Ordinal))
        {
            localEvents.LocalStateUnreadable(AgentStateStore.ReasonIdentitySetMismatch);
            return null;
        }

        if (SnapshotFetcher.Decompress(file.Compressed, SyncProtocol.MaxIdentitySetBytes, out var json) != DecompressResult.Ok)
        {
            localEvents.LocalStateUnreadable(AgentStateStore.ReasonIdentitySet);
            return null;
        }

        var activation = Activate(localActivator, file.Environment, file.Generation, json);
        if (activation.Status == IdentityActivationStatus.Rejected)
        {
            localEvents.LocalIdentitySetRejected(activation.Generation, RejectCode(activation));
            return null;
        }

        localEvents.LocalIdentitySetActivated(activation.Environment, activation.Generation);
        return new IdentitySetIdentity(activation.Environment, activation.Generation);
    }

    /// <summary>
    /// Bir <c>identity</c> satırını işler; yeni nesil bekleyen neslin yerini alır ve hemen işlenir. G bekleyen nesilse ve
    /// yeniden deneme anı gelmediyse çekilmez: bekleme sürer (geri çekilme). G uygulanan nesle (aynı ortamda) ya da son
    /// reddedilen nesle eşitse çekilmez. Aksi halde küme çekilir ve yalnız tam, sınır içi küme etkinleştiriciye verilir.
    /// Etkinleştiricinin istisnası dışarı taşınır (döngü hatası, K-026).
    /// </summary>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal async Task<IdentityResult> HandleAsync(long generation, CancellationToken cancellationToken)
    {
        // CP aynı nesli her yeniden bağlanmada yeniden bildirir; hemen çekmek hatalı ucu geri çekilmesiz yoklardı.
        if (_pending == generation && timeProvider.GetUtcNow() < _retryAt)
        {
            return new IdentityResult(IdentityOutcome.Ignored);
        }

        _pending = null;
        if (AppliedGeneration == generation || Rejected?.Generation == generation)
        {
            return new IdentityResult(IdentityOutcome.Ignored);
        }

        var fetch = await _fetcher.FetchAsync(generation, AppliedGeneration, cancellationToken).ConfigureAwait(false);
        switch (fetch.Kind)
        {
            case IdentitySetFetchKind.Transport:
                return new IdentityResult(IdentityOutcome.Transport);
            case IdentitySetFetchKind.Stop:
                return new IdentityResult(IdentityOutcome.Stopped, fetch.Stop);
            case IdentitySetFetchKind.Failed:
                // Akış kapanmaz: nesil n. hatadan sonra yeniden denenir (FR-10.11).
                _pending = generation;
                _failures++;
                _retryAt = timeProvider.GetUtcNow() + Backoff.IdentityRetryDelay(_failures);
                events.IdentitySetFetchFailed(generation, fetch.Code!);
                return new IdentityResult(IdentityOutcome.FetchFailed);
        }

        _failures = 0;
        switch (fetch.Kind)
        {
            case IdentitySetFetchKind.NotModified:
                return new IdentityResult(IdentityOutcome.NotModified);
            case IdentitySetFetchKind.NotFound:
                return new IdentityResult(IdentityOutcome.NotFound);
            case IdentitySetFetchKind.Rejected:
                Reject(fetch.Generation, fetch.Code!);
                return new IdentityResult(IdentityOutcome.Rejected);
        }

        var activation = Activate(activator, environment, fetch.Generation, fetch.Json);
        switch (activation.Status)
        {
            case IdentityActivationStatus.Applied:
                Persist(new IdentitySetFile(activation.Environment, activation.Generation, fetch.Compressed));
                setApplied(new IdentitySetIdentity(activation.Environment, activation.Generation));
                metrics.SetIdentityRejected(false);
                events.IdentitySetApplied(activation.Environment, activation.Generation);
                reportNow();
                return new IdentityResult(IdentityOutcome.Applied);
            case IdentityActivationStatus.Unchanged:
                setApplied(new IdentitySetIdentity(activation.Environment, activation.Generation));
                metrics.SetIdentityRejected(false);
                return new IdentityResult(IdentityOutcome.Unchanged);
            default:
                Reject(activation.Generation, RejectCode(activation));
                return new IdentityResult(IdentityOutcome.Rejected);
        }
    }

    /// <summary>
    /// Bekleyen nesil varsa ve yeniden deneme anı geldiyse onu <see cref="HandleAsync"/> ile yeniden işler; aksi halde
    /// istek yapmaz ve <see cref="IdentityOutcome.Ignored"/> döner.
    /// </summary>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal Task<IdentityResult> RetryIfDueAsync(CancellationToken cancellationToken) =>
        _pending is { } pending && timeProvider.GetUtcNow() >= _retryAt
            ? HandleAsync(pending, cancellationToken)
            : Task.FromResult(new IdentityResult(IdentityOutcome.Ignored));

    // Açılmış JSON etkin özel anahtarı taşır; etkinleştirmeden sonra (istisnada da) bellekte sıfırlanır.
    private static IdentityActivation Activate(
        IIdentityActivator port, string setEnvironment, long generation, ReadOnlyMemory<byte> json)
    {
        try
        {
            return port.Activate(setEnvironment, generation, json.Span);
        }
        finally
        {
            MemoryMarshal.AsMemory(json).Span.Clear();
        }
    }

    private static string RejectCode(IdentityActivation activation) => activation.Code ?? WorkerAgent.UnknownRejectCode;

    private void Reject(long generation, string code)
    {
        Volatile.Write(ref _rejected, new RejectedIdentitySet(generation, code));
        metrics.SetIdentityRejected(true);
        events.IdentitySetRejected(generation, code);
        reportNow();
    }

    // Etkinleşen küme yazılamazsa etkinleştirme geçerli kalır ve önceki dosya değişmez (snapshot kuralı); olay
    // işletmeciye bildirir. İstisna metni yol içerebilir, olaya yalnız sabit neden kodu gider.
    private void Persist(IdentitySetFile file)
    {
        try
        {
            store.WriteIdentitySet(file);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or MasterKeyException
                                       or ArgumentException)
        {
            events.LocalStateWriteFailed(AgentStateStore.ReasonIdentitySet);
        }
    }
}

/// <summary>Son reddedilen kimlik nesli ve ret kodu.</summary>
internal sealed record RejectedIdentitySet(long Generation, string Code);

/// <summary>Bir <c>identity</c> satırının ya da yeniden denemenin sonucu.</summary>
internal enum IdentityOutcome
{
    /// <summary>
    /// Nesil uygulanan ya da son reddedilen nesildir, ya da (bekleyen nesil için) yeniden deneme zamanı gelmedi; çekilmedi.
    /// </summary>
    Ignored,

    Applied,
    Unchanged,
    Rejected,

    /// <summary>304: küme uygulanan nesille aynı.</summary>
    NotModified,

    /// <summary>404 <c>not_found</c>: ortamın kümesi yok.</summary>
    NotFound,

    /// <summary>Çekme hatası; nesil bekleyen nesildir, akış sürer.</summary>
    FetchFailed,

    /// <summary>Taşıma hatası; döngü biter ve yeniden bağlanır.</summary>
    Transport,

    /// <summary>Kimlik yanıtı; <see cref="IdentityResult.Stop"/> doludur.</summary>
    Stopped,
}

/// <summary>Kimlik satırının sonucu ve kimlik yanıtındaysa durma nedeni.</summary>
internal readonly record struct IdentityResult(IdentityOutcome Outcome, RenewalStop? Stop = null);
