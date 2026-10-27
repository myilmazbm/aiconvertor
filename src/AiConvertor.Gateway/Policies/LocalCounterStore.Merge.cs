using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using AiConvertor.Core.Sync;
using AiConvertor.Spi.Counters;
using Microsoft.Extensions.Logging;

namespace AiConvertor.Gateway.Policies;

// Sayaç birleştirmesi (K-024, MR-3, FR-4.8; docs/politikalar.md "Sayaç deposu → Birleştirme", docs/senkron-protokolu.md
// "Sayaç birleştirme"). İstek yolu yalnız giriş kilidini alır ve kirli kuyruğa kilitsiz ekler. Gönderim, onay, ret ve ortam
// değişimi Agent'ın çağrısında birleştirme kilidi altında, giriş kilitleri sırayla alınarak yapılır (kilit sırası:
// birleştirme → giriş). İstek yolunda ağ çağrısı ve porta bağlı bekleme yoktur.
internal sealed partial class LocalCounterStore : ICounterExchange
{
    public const string MergeStaleName = "aiconvertor.gateway.counters.merge_stale";
    public const string MergedBatchesName = "aiconvertor.gateway.counters.merged_batches";
    public const string MergeBacklogName = "aiconvertor.gateway.counters.merge_backlog";
    public const string DroppedName = "aiconvertor.gateway.counters.dropped";
    public const string DroppedReasonTag = "reason";

    /// <summary>Toplamı dönmeyen ya da reddedilen kova bu süre yalnız yereldir (K-024).</summary>
    public static readonly TimeSpan BucketLocalOnlyPeriod = TimeSpan.FromMinutes(10);

    /// <summary>Birleştirilen kovanın en uzun RefillPeriod'u: gönderimin expires_at'i (now + RefillPeriod) sayaç ömrünü aşamaz.</summary>
    public static readonly TimeSpan MaxMergedRefillPeriod = SyncProtocol.MaxCounterExpiry;

    /// <summary>
    /// Kova toparlanma eşiğinin alt sınırı (iki tur aralığı): son uygulanan toplamdan bu yana en az
    /// max(RefillPeriod, bu süre) geçmişse onay borç yazmaz. Kısa dolum süreli kovada her turdaki borç böylece değişmez.
    /// </summary>
    private static readonly long StaleDebitMinTicks = 2 * SyncProtocol.CounterExchangeInterval.Ticks;

    private static readonly TimeSpan RejectLogInterval = TimeSpan.FromMinutes(1);
    private static readonly KeyValuePair<string, object?> DroppedNotApplied = new(DroppedReasonTag, "not_applied");
    private static readonly KeyValuePair<string, object?> DroppedRejected = new(DroppedReasonTag, "rejected");
    private static readonly KeyValuePair<string, object?> DroppedExpired = new(DroppedReasonTag, "expired");
    private static readonly KeyValuePair<string, object?> DroppedUnmergeable = new(DroppedReasonTag, "unmergeable");

    private readonly Lock _mergeGate = new();
    private readonly Lock _staleGate = new();
    private readonly ConcurrentQueue<Entry> _dirty = new();
    private readonly Counter<long>? _mergedBatches;
    private readonly Counter<long>? _dropped;

    // İstek yolu birleştirmeyi yalnız bağlanmadan sonra izler; bağlanma geri alınmaz.
    private volatile bool _attached;
    private string? _environment;
    private string _epoch = string.Empty;
    private long _seq;
    private Batch? _inflight;

    // Kuyruktaki öğe sayısının üst sınırı: ekleme sayacı önce artırır, gönderim düşmeyi tur sonuna bırakır.
    private int _dirtyCount;
    private long _progressAt;
    private int _stale;
    private long _rejectLoggedAt;
    private bool _rejectLogged;

    // Doygunluk (verim tavanı): yalnız birleştirme kilidi altında okunur ve yazılır. _saturatedSince ilk doygun turun
    // zaman damgasıdır (GetTimestamp); 0 = doygun değil.
    private long _saturatedSince;
    private bool _backlogLogged;

    // Birleştirilemeyen anahtar uyarısı yazılmış kapsamlar (5b2M-1 (4)); küme MaxUnmergeableScopes ile sınırlıdır.
    private readonly ConcurrentDictionary<string, byte> _unmergeableScopes = new(StringComparer.Ordinal);
    private int _unmergeableScopeCount;

    /// <summary>Kirli kuyruğun tavanı (Mİ-2); testler küçültür.</summary>
    internal int MaxDirtyEntries { get; init; } = DefaultMaxEntries;

    /// <summary>
    /// <c>CounterNotMergeable</c> uyarısının en çok yazıldığı kapsam sayısı. Kapsam eklentiden gelebilir; tavandan sonra
    /// yeni kapsam uyarılmaz, <c>dropped{reason=unmergeable}</c> sayacı sürer. Testler küçültür.
    /// </summary>
    internal int MaxUnmergeableScopes { get; init; } = 1_024;

    /// <summary>Kirli kuyruğun uzunluğu (<c>merge_backlog</c>).</summary>
    internal int Backlog => Math.Max(0, Volatile.Read(ref _dirtyCount));

    public CounterReport? PrepareReport(string environment, int maxEntries)
    {
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxEntries, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(maxEntries, SyncProtocol.MaxCounterEntriesPerReport);

        CounterReport? report;
        lock (_mergeGate)
        {
            if (!_attached)
            {
                (_environment, _epoch, _seq) = (environment, NewEpoch(), 0);
                Volatile.Write(ref _progressAt, _timeProvider.GetTimestamp());
                _attached = true;
            }
            else if (!string.Equals(environment, _environment, StringComparison.Ordinal))
            {
                ChangeEnvironment(environment);
            }

            report = _inflight?.Report ?? Freeze(maxEntries);
        }

        // Agent her turda çağırır: gösterge okunmasa da bayatlık geçişi loglanır.
        ObserveStale();
        return report;
    }

    public void Complete(CounterAck ack)
    {
        ArgumentNullException.ThrowIfNull(ack);

        lock (_mergeGate)
        {
            // Yanlış epoch'lu ya da eski seq'li onay gönderimi onaylamaz; gönderim uçuşta kalır ve yeniden gönderilir.
            if (_inflight is { } batch && string.Equals(ack.Epoch, _epoch, StringComparison.Ordinal)
                && ack.AppliedSeq >= batch.Report.Seq)
            {
                var totals = MatchTotals(batch, ack.Totals);
                var timestamp = _timeProvider.GetTimestamp();
                for (var i = 0; i < batch.Items.Length; i++)
                {
                    var (entry, slot) = batch.Items[i];
                    lock (entry)
                    {
                        // Silinmiş girişe gelen onay yok sayılır.
                        if (!entry.Removed && !(slot?.Apply(totals[i])
                            ?? ((BucketEntry)entry).Apply(totals[i], timestamp, _timeProvider)))
                        {
                            _dropped?.Add(1, DroppedNotApplied);
                        }
                    }
                }

                Volatile.Write(ref _inflight, null);
                Volatile.Write(ref _progressAt, timestamp);
                _mergedBatches?.Add(1);
            }
        }

        ObserveStale();
    }

    public void Reject()
    {
        lock (_mergeGate)
        {
            if (_inflight is not { } batch)
            {
                return;
            }

            // Toplamı dönmeyen anahtar kuralı; ilerleme anı değişmez.
            var timestamp = _timeProvider.GetTimestamp();
            foreach (var (entry, slot) in batch.Items)
            {
                lock (entry)
                {
                    if (!entry.Removed)
                    {
                        _ = slot?.Apply(null) ?? ((BucketEntry)entry).Apply(null, timestamp, _timeProvider);
                        _dropped?.Add(1, DroppedRejected);
                    }
                }
            }

            Volatile.Write(ref _inflight, null);
            if (_logger is not null
                && (!_rejectLogged || _timeProvider.GetElapsedTime(_rejectLoggedAt, timestamp) >= RejectLogInterval))
            {
                (_rejectLogged, _rejectLoggedAt) = (true, timestamp);
                LogMergeRejected(_logger);
            }
        }
    }

    /// <summary>
    /// <c>merge_stale</c> değeri: depo bağlı, bekleyen veri (uçuşta gönderim ya da kuyrukta giriş) var ve ilerleme anından
    /// bu yana en az <see cref="SyncProtocol.CounterMergeStaleAfter"/> geçmiş. Bayat duruma geçiş ve toparlanma bir kez
    /// loglanır. Ölçüm geri çağrısı, <see cref="PrepareReport"/>, <see cref="Complete"/> ve birleştirilen sayaç çağrıları
    /// kullanır.
    /// </summary>
    internal bool ObserveStale()
    {
        var stale = IsStale(out _);
        if ((stale ? 1 : 0) == Volatile.Read(ref _stale))
        {
            return stale;
        }

        // Geçiş kilit altında taze saatle yeniden hesaplanır: daha eski anla hesaplayan eşzamanlı bir çağıran durumu geri
        // çeviremez.
        lock (_staleGate)
        {
            stale = IsStale(out var elapsed);
            if ((stale ? 1 : 0) != Volatile.Read(ref _stale))
            {
                Volatile.Write(ref _stale, stale ? 1 : 0);
                if (_logger is null)
                {
                    return stale;
                }

                if (stale)
                {
                    LogMergeStale(_logger, (long)elapsed.TotalSeconds);
                }
                else
                {
                    LogMergeRecovered(_logger);
                }
            }
        }

        return stale;
    }

    // İstek yolunda giriş kilidi altında çağrılır. Tavan doluysa giriş eklenmez ve Dirty kurulmaz: miktar yerelde sayılır,
    // sonraki alımda yeniden denenir (Mİ-2). Birleştirme kümesinde olmayan anahtarın alımı hiç gönderilmez.
    private void MarkDirty(Entry entry)
    {
        if (!entry.Mergeable)
        {
            Unmergeable(entry);
            return;
        }

        if (entry.Dirty)
        {
            return;
        }

        var count = Interlocked.Increment(ref _dirtyCount);
        if (count > MaxDirtyEntries)
        {
            Interlocked.Decrement(ref _dirtyCount);
            return;
        }

        // Bekleyen veri yokken ilk ekleme ilerleme anını kurar: trafiksiz geçen süre alarm üretmez.
        if (count == 1 && Volatile.Read(ref _inflight) is null)
        {
            Volatile.Write(ref _progressAt, _timeProvider.GetTimestamp());
        }

        entry.Dirty = true;
        _dirty.Enqueue(entry);
    }

    // 5b2M-1 (4): local+merge istenen ama anahtarı birleştirme kuralına uymayan (CounterReportRules.IsMergeableKey) alım
    // yalnız bu Worker'da sayılır. Sinyal istek başına sayaç ve kapsam başına bir Warning'dir. Uyarı yalnız kaçışlanmış
    // kapsamı yazar; bölüm (istemci adresi, tüketici) kişisel veri olabilir (MR-11).
    private void Unmergeable(Entry entry)
    {
        _dropped?.Add(1, DroppedUnmergeable);
        var scope = entry.Key.Scope;
        if (_logger is null || _unmergeableScopes.ContainsKey(scope)
            || !TryReserve(ref _unmergeableScopeCount, MaxUnmergeableScopes))
        {
            return;
        }

        if (_unmergeableScopes.TryAdd(scope, 0))
        {
            LogNotMergeable(_logger, SanitizeScope(scope));
        }
        else
        {
            Interlocked.Decrement(ref _unmergeableScopeCount);
        }
    }

    // Saat yalnız bekleyen veri varken okunur.
    private bool IsStale(out TimeSpan elapsed)
    {
        elapsed = TimeSpan.Zero;
        if (!_attached || (Volatile.Read(ref _inflight) is null && Volatile.Read(ref _dirtyCount) <= 0))
        {
            return false;
        }

        elapsed = _timeProvider.GetElapsedTime(Volatile.Read(ref _progressAt), _timeProvider.GetTimestamp());
        return elapsed >= SyncProtocol.CounterMergeStaleAfter;
    }

    // Birleştirme kilidi altında, uçuşta gönderim yokken çağrılır.
    private CounterReport? Freeze(int maxEntries)
    {
        var builder = new ReportBuilder(this, maxEntries);

        // Her kuyruk öğesine bu turda en çok bir kez bakılır; geri eklenen giriş ikinci kez işlenmez. Sayaç tur sonunda
        // düşülür: tur sürerken bekleyen veri görünür kalır ve istek yolu ilerleme anını yeniden kurmaz.
        var budget = Volatile.Read(ref _dirtyCount);
        var taken = 0;
        while (budget-- > 0 && !builder.Full && _dirty.TryDequeue(out var entry))
        {
            bool requeue;
            lock (entry)
            {
                // Silinmiş giriş atılır. Gönderime sığmayan ya da sonraki gönderime kalan miktarı olan giriş kuyruğun
                // sonuna döner.
                entry.Dirty = requeue = !entry.Removed && entry.Freeze(builder);
                if (requeue)
                {
                    _dirty.Enqueue(entry);
                }
            }

            if (!requeue)
            {
                taken++;
            }
        }

        CounterReport? report = null;
        if (builder.Deltas.Count > 0)
        {
            report = new CounterReport { Epoch = _epoch, Seq = ++_seq, Entries = [.. builder.Deltas] };
            Volatile.Write(ref _inflight, new Batch(report, [.. builder.Items]));
        }

        var backlog = Interlocked.Add(ref _dirtyCount, -taken);
        TrackSaturation(builder.Full && backlog > 0, builder.Timestamp, backlog, maxEntries);
        return report;
    }

    // Birleştirme kilidi altında, her dondurmanın sonunda. Doygun tur: gönderim dolu ve kuyrukta öğe kaldı. Onaylar
    // sürdüğü için merge_stale bu durumu göstermez; birleşme tur başına gönderim sınırına takılır ve küresel limit yerel
    // limite kayar (FR-4.8). Kapsam, bölüm ve istemci adresi yazılmaz.
    private void TrackSaturation(bool saturated, long timestamp, int backlog, int perReport)
    {
        if (!saturated)
        {
            _saturatedSince = 0;
            if (_backlogLogged)
            {
                _backlogLogged = false;
                if (_logger is not null)
                {
                    LogMergeBacklogCleared(_logger);
                }
            }

            return;
        }

        if (_saturatedSince == 0)
        {
            _saturatedSince = timestamp;
            return;
        }

        var elapsed = _timeProvider.GetElapsedTime(_saturatedSince, timestamp);
        if (!_backlogLogged && elapsed >= SyncProtocol.CounterMergeStaleAfter)
        {
            _backlogLogged = true;
            if (_logger is not null)
            {
                LogMergeBacklog(_logger, backlog, (long)elapsed.TotalSeconds, perReport);
            }
        }
    }

    // Yeni epoch; uçuştaki gönderim ve kuyruk atılır; önceki ortamın alımları raporlanmaz ve kararı etkilemez (MR-4).
    // Kuyruk girişlerden önce boşaltılır: aradaki alımın eklediği giriş kuyrukta kalır ve kaybolmaz; en kötü durumda
    // kuyrukta iki kez bulunur ve ikinci öğe boş geçer.
    private void ChangeEnvironment(string environment)
    {
        (_environment, _epoch, _seq) = (environment, NewEpoch(), 0);
        Volatile.Write(ref _inflight, null);
        var drained = 0;
        while (_dirty.TryDequeue(out _))
        {
            drained++;
        }

        ResetEntries(_buckets);
        ResetEntries(_windows);
        ResetEntries(_slidings);
        Interlocked.Add(ref _dirtyCount, -drained);
        Volatile.Write(ref _progressAt, _timeProvider.GetTimestamp());

        // Önceki ortamın kuyruğu atıldı: doygunluk süresi yeni ortamın ilk doygun turundan sayılır; toparlanma loglanmaz.
        (_saturatedSince, _backlogLogged) = (0, false);
    }

    private static void ResetEntries<TEntry>(ConcurrentDictionary<CounterKey, TEntry> map)
        where TEntry : Entry
    {
        foreach (var pair in map)
        {
            lock (pair.Value)
            {
                pair.Value.ResetMerge();
                pair.Value.Dirty = false;
            }
        }
    }

    // Onaydaki toplamları gönderimin öğelerine eşler: null öğe, gönderimde olmayan anahtar ve yinelenen anahtarın sonraki
    // öğeleri yok sayılır.
    private static long?[] MatchTotals(Batch batch, IReadOnlyList<CounterTotal>? totals)
    {
        var matched = new long?[batch.Items.Length];
        if (totals is null || totals.Count == 0)
        {
            return matched;
        }

        var entries = batch.Report.Entries;
        var index = new Dictionary<MergeKey, int>(entries.Count);
        for (var i = 0; i < entries.Count; i++)
        {
            var delta = entries[i];
            index.TryAdd(
                new MergeKey(delta.Scope, delta.Partition, delta.Kind, delta.WindowStart, delta.WindowSeconds), i);
        }

        foreach (var total in totals)
        {
            if (total?.Scope is not null && total.Kind is not null
                && index.TryGetValue(new MergeKey(total.Scope, total.Partition, total.Kind, total.WindowStart,
                    total.WindowSeconds), out var i)
                && matched[i] is null)
            {
                matched[i] = total.Total;
            }
        }

        return matched;
    }

    private static string NewEpoch() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));

    private static long UnixSeconds(long utcTicks) => FloorDiv(UnixTicks(utcTicks), TimeSpan.TicksPerSecond, out _);

    private (Counter<long> MergedBatches, Counter<long> Dropped) CreateMergeInstruments(IMeterFactory meterFactory)
    {
        var meter = meterFactory.Create(GatewayMetrics.MeterName);
        meter.CreateObservableGauge(MergeStaleName, () => ObserveStale() ? 1 : 0,
            description: "1 while counter merge data is pending and no acknowledgement has been applied for 15 s, so decisions use local counts; otherwise 0.");
        meter.CreateObservableGauge(MergeBacklogName, () => Backlog, "{entry}",
            "Counter entries waiting to be sent to the control plane.");
        return (meter.CreateCounter<long>(MergedBatchesName, "{batch}", "Counter batches acknowledged and applied."),
            meter.CreateCounter<long>(DroppedName, "{slot}", "Counter slots whose pending or in-flight amount was dropped."));
    }

    [LoggerMessage(EventId = 3, EventName = "CounterMergeStale", Level = LogLevel.Warning,
        Message = "Counter merge has not reached the control plane for {Seconds} s; decisions use local counts.")]
    private static partial void LogMergeStale(ILogger logger, long seconds);

    [LoggerMessage(EventId = 4, EventName = "CounterMergeRecovered", Level = LogLevel.Information,
        Message = "Counter merge reached the control plane again; decisions use merged counts.")]
    private static partial void LogMergeRecovered(ILogger logger);

    [LoggerMessage(EventId = 5, EventName = "CounterMergeRejected", Level = LogLevel.Warning,
        Message = "The control plane rejected a counter batch; its keys are counted locally for now.")]
    private static partial void LogMergeRejected(ILogger logger);

    [LoggerMessage(EventId = 6, EventName = "CounterMergeBacklog", Level = LogLevel.Warning,
        Message = "Counter merge is behind: {Backlog} entries are still queued after {Seconds} s of full reports; "
            + "merging is limited to {PerReport} entries per round and the global limits drift towards local limits.")]
    private static partial void LogMergeBacklog(ILogger logger, long backlog, long seconds, int perReport);

    [LoggerMessage(EventId = 7, EventName = "CounterMergeBacklogCleared", Level = LogLevel.Information,
        Message = "Counter merge caught up; the queue fits into one report again.")]
    private static partial void LogMergeBacklogCleared(ILogger logger);

    [LoggerMessage(EventId = 8, EventName = "CounterNotMergeable", Level = LogLevel.Warning,
        Message = "Counter scope {Scope} uses local+merge, but a key of it does not meet the merge key rule; its takes "
            + "are counted on this worker only.")]
    private static partial void LogNotMergeable(ILogger logger, string scope);

    private readonly record struct MergeKey(string Scope, string? Partition, string Kind, long WindowStart,
        long WindowSeconds);

    /// <summary>Gönderim öğesi: pencere yuvası ya da (yuva null) kova girişi.</summary>
    private readonly record struct Pending(Entry Entry, WindowSlot? Slot);

    /// <summary>Uçuştaki gönderim; <see cref="Items"/>, <see cref="CounterReport.Entries"/> ile aynı sıradadır.</summary>
    private sealed class Batch(CounterReport report, Pending[] items)
    {
        public CounterReport Report { get; } = report;

        public Pending[] Items { get; } = items;
    }

    /// <summary>Dondurulan gönderim; girişler kendi kilitleri altında ekler.</summary>
    private sealed class ReportBuilder(LocalCounterStore store, int maxEntries)
    {
        public List<CounterDelta> Deltas { get; } = [];

        public List<Pending> Items { get; } = [];

        public LocalCounterStore Store { get; } = store;

        /// <summary>Dondurma anı (UTC tick).</summary>
        public long UtcNow { get; } = store._timeProvider.GetUtcNow().UtcTicks;

        /// <summary>Dondurma anı (<see cref="TimeProvider.GetTimestamp"/>).</summary>
        public long Timestamp { get; } = store._timeProvider.GetTimestamp();

        public bool Full => Deltas.Count >= maxEntries;

        /// <summary>
        /// Yuvanın gönderilmemiş miktarını (Own − OwnApplied − Inflight) ekler; en çok MaxCounterDelta gönderilir.
        /// Yalnız yerel yuva ve Unix döneminden önceki pencere gönderilmez. Bu turda eklenmiş (uçuştaki) ya da sığmayan
        /// miktar sonraki gönderime kalır.
        /// </summary>
        /// <returns>Sonraki gönderime kalan miktar varsa true.</returns>
        public bool Add(Entry entry, WindowSlot slot, string kind, long expiresAt)
        {
            var unsent = slot.Own - slot.OwnApplied - slot.Inflight;
            if (slot.LocalOnly || slot.Start < 0 || unsent <= 0)
            {
                return false;
            }

            if (slot.Inflight != 0 || Full)
            {
                return true;
            }

            var delta = Math.Min(unsent, SyncProtocol.MaxCounterDelta);
            slot.Inflight = delta;
            Append(entry, slot, kind, slot.Start, slot.Seconds, delta, expiresAt);
            return unsent > delta;
        }

        public void Append(Entry entry, WindowSlot? slot, string kind, long windowStart, long windowSeconds, long delta,
            long expiresAt)
        {
            Deltas.Add(new CounterDelta
            {
                Scope = entry.Key.Scope,
                Partition = entry.Key.Partition,
                Kind = kind,
                WindowStart = windowStart,
                WindowSeconds = windowSeconds,
                Delta = delta,
                ExpiresAt = expiresAt,
            });
            Items.Add(new Pending(entry, slot));
        }
    }

    /// <summary>
    /// Pencere yuvası: sabit pencerenin geçerli penceresi ya da kayan pencerenin i ya da i − 1 penceresi. Giriş kilidi
    /// altında okunur ve yazılır. Uçuştaki gönderim yuva nesnesini tutar; onay, pencere dönse de kendi yuvasına yazılır
    /// (Mİ-4, SB-5).
    /// </summary>
    private sealed class WindowSlot(long start, long seconds)
    {
        /// <summary>Yerel izinli alımlar.</summary>
        public long Own;

        /// <summary>Onaylı toplama girmiş kendi alımları.</summary>
        public long OwnApplied;

        /// <summary>Uçuştaki gönderimdeki miktar.</summary>
        public long Inflight;

        /// <summary>Son onaydaki küresel toplam.</summary>
        public long Known;

        /// <summary>Toplamı dönmedi: yuvanın ömrü boyunca gönderilmez.</summary>
        public bool LocalOnly;

        /// <summary>Pencerenin başlangıcı (Unix sn).</summary>
        public long Start { get; } = start;

        /// <summary>Pencerenin uzunluğu (sn); window_seconds.</summary>
        public long Seconds { get; } = seconds;

        /// <summary>Karar sayacı Known + Own − OwnApplied; Known CP'den geldiği için toplam doyar.</summary>
        public long Count
        {
            get
            {
                var own = Own - OwnApplied;
                return Known > long.MaxValue - own ? long.MaxValue : Known + own;
            }
        }

        /// <summary>
        /// Onaydaki toplamı uygular. Toplam yoksa uçuştaki miktar atılır ve yuva yalnız yerel olur; miktar yerel kararda
        /// sayılmaya devam eder.
        /// </summary>
        /// <returns>Toplam uygulandıysa true.</returns>
        public bool Apply(long? total)
        {
            if (total is not { } value)
            {
                (Inflight, LocalOnly) = (0, true);
                return false;
            }

            // Bozuk bir yanıt karar sayacını eksiye indirmesin.
            (Known, OwnApplied, Inflight) = (Math.Max(0, value), OwnApplied + Inflight, 0);
            return true;
        }

        public void Reset() => (OwnApplied, Known, Inflight, LocalOnly) = (Own, 0, 0, false);
    }

    private sealed partial class WindowEntry
    {
        // Bitmiş pencerenin miktarı anlamsızdır ve gönderilmez.
        public override bool Freeze(ReportBuilder builder) =>
            _slot is { } slot && builder.UtcNow < _end
            && builder.Add(this, slot, CounterKinds.FixedWindow, slot.Start + slot.Seconds);

        public override void ResetMerge() => _slot?.Reset();
    }

    private sealed partial class SlidingEntry
    {
        // k yuvası now < (k + 2)·W iken tahmine girer; kullanılmayan yuvanın miktarı anlamsızdır ve gönderilmez. Satır yuva
        // sonundan bir pencere sonra (yuva sonu + W) silinebilir.
        public override bool Freeze(ReportBuilder builder)
        {
            if (_current is not { } current)
            {
                return false;
            }

            var index = FloorDiv(UnixTicks(builder.UtcNow), _window, out _);
            var more = false;
            if (_previous is { } previous && index <= _index)
            {
                more = builder.Add(this, previous, CounterKinds.SlidingWindow, previous.Start + 2 * previous.Seconds);
            }

            if (index <= _index + 1)
            {
                more |= builder.Add(this, current, CounterKinds.SlidingWindow, current.Start + 2 * current.Seconds);
            }

            return more;
        }

        public override void ResetMerge()
        {
            _current?.Reset();
            _previous?.Reset();
        }
    }

    /// <summary>
    /// Kovanın birleştirme durumu. Başka Worker'ların tüketimi yerel kovadan düşülür: iki onay arasında
    /// (total − Known) − Inflight. İlk onay taban çizgisini kurar ve borç yazmaz; borç −C × P birimin altına inmez. Son
    /// uygulanan toplam max(RefillPeriod, iki tur aralığı) kadar eskiyse onay borç yazmaz, taban çizgisini yeniler.
    /// Gönderilmemiş miktar (Unsent) en çok bir RefillPeriod'luk tüketimdir; yalnız yerelken alım Unsent'e girmez.
    /// </summary>
    private sealed partial class BucketEntry
    {
        private long _known;
        private long _knownAt;
        private bool _hasBaseline;
        private long _inflight;
        private long _unsent;
        private long _unsentAt;
        private long _lastTake;
        private long _localOnlyAt;
        private bool _localOnly;

        /// <summary>Gönderilmemiş ya da uçuştaki kendi alımı var mı.</summary>
        public bool HasPending => _unsent != 0 || _inflight != 0;

        /// <summary>
        /// Süpürülebilir mi: M2 kuralıyla dolu ve bekleyen miktarı yok ya da son yerel alımdan bu yana en az RefillPeriod
        /// geçmiş. RefillPeriod'dan eski tüketim kovaların birleşik durumunu artık etkilemez (Mİ-2).
        /// </summary>
        public bool IsSweepable(long now, TimeProvider timeProvider) =>
            IsFull(now, timeProvider)
            && (!HasPending || timeProvider.GetElapsedTime(_lastTake, now).Ticks >= _period);

        public override bool Freeze(ReportBuilder builder)
        {
            // expires_at = ⌈now + RefillPeriod⌉ (Unix sn). Yalnız yerelken Unsent boştur.
            ExpireUnsent(builder.Timestamp, builder.Store);
            var expires = (Int128)UnixTicks(builder.UtcNow) + _period;
            if (_unsent == 0 || _period > MaxMergedRefillPeriod.Ticks || expires <= 0)
            {
                return false;
            }

            if (_inflight != 0 || builder.Full)
            {
                return true;
            }

            var delta = Math.Min(_unsent, SyncProtocol.MaxCounterDelta);
            (_unsent, _inflight) = (_unsent - delta, delta);
            builder.Append(this, null, CounterKinds.TokenBucket, 0, 0, delta, CeilDiv(expires, TimeSpan.TicksPerSecond));
            return _unsent > 0;
        }

        public override void ResetMerge() =>
            (_known, _hasBaseline, _inflight, _unsent, _localOnly) = (0, false, 0, 0, false);

        /// <summary>
        /// Onaydaki toplamı uygular. Toplam yoksa uçuştaki ve gönderilmemiş miktar atılır ve kova
        /// <see cref="BucketLocalOnlyPeriod"/> boyunca yalnız yereldir; Known değişmez.
        /// </summary>
        /// <returns>Toplam uygulandıysa true.</returns>
        public bool Apply(long? total, long now, TimeProvider timeProvider)
        {
            // Pencere yuvasındaki LocalOnly ile aynı anlam: eski tüketim sonradan raporlanırsa öteki Worker'lara geçersiz
            // borç yazar ve haksız 429 üretir (netleştirme tur 1).
            if (total is not { } value)
            {
                (_inflight, _unsent, _localOnly, _localOnlyAt) = (0, 0, true, now);
                return false;
            }

            // İlk onay ve geri giden toplam (CP satırı silinip yeniden kurulmuş) taban çizgisini kurar; borç yazılmaz.
            // Bayat taban çizgisi de yenilenir: son uygulanan toplamdan bu yana en az max(RefillPeriod, iki tur) geçtiyse
            // aradaki başka Worker tüketimi, gönderen taraftaki ExpireUnsent ve süpürmeyle aynı ilkeyle, birleşik durumu
            // artık etkilemez. Topluca borç yazılsaydı Reject, toplamı dönmeyen yuva ya da kesinti sonrası toparlanan
            // Worker'ın kovası −C'ye iner ve limit altındaki trafiğe yaklaşık bir RefillPeriod 429 üretirdi (Mİ-2).
            if (_hasBaseline && value >= _known
                && timeProvider.GetElapsedTime(_knownAt, now).Ticks < Math.Max(_period, StaleDebitMinTicks))
            {
                var remote = (Int128)value - _known - _inflight;
                if (remote > 0)
                {
                    Debit(remote, now, timeProvider);
                }
            }

            (_known, _knownAt, _hasBaseline, _inflight) = (value, now, true, 0);
            return true;
        }

        // Yalnız yerelken yapılan alım gönderilmez, süre bitince de gönderilmez.
        private void Taken(long cost, long now, TimeProvider timeProvider, LocalCounterStore? merge)
        {
            _lastTake = now;
            if (merge is null)
            {
                return;
            }

            if (!Mergeable)
            {
                merge.Unmergeable(this);
                return;
            }

            if (IsLocalOnly(now, timeProvider))
            {
                return;
            }

            ExpireUnsent(now, merge);
            if (_unsent == 0)
            {
                _unsentAt = now;
            }

            _unsent += cost;
            merge.MarkDirty(this);
        }

        // Birikimi RefillPeriod'dan eski gönderilmemiş miktar atılır ve birikim yeniden başlar: o tüketim kovaların birleşik
        // durumunu artık etkilemez. Kesintiden sonra topluca gönderilseydi öteki Worker'ların kovasını −C'ye indirir ve
        // limit altındaki trafiğe yaklaşık bir RefillPeriod 429 üretirdi.
        private void ExpireUnsent(long now, LocalCounterStore store)
        {
            if (_unsent != 0 && store._timeProvider.GetElapsedTime(_unsentAt, now).Ticks >= _period)
            {
                _unsent = 0;
                store._dropped?.Add(1, DroppedExpired);
            }
        }

        private bool IsLocalOnly(long now, TimeProvider timeProvider)
        {
            if (_localOnly && timeProvider.GetElapsedTime(_localOnlyAt, now) >= BucketLocalOnlyPeriod)
            {
                _localOnly = false;
            }

            return _localOnly;
        }

        // Borç dolumdan sonra düşülür: kova şimdiki düzeyinden borçlanır.
        private void Debit(Int128 remote, long now, TimeProvider timeProvider)
        {
            Refill(now, timeProvider);
            var floor = -_capacity * _period;

            // remote > 2C iken sonuç zaten tabanın altındadır; çarpım taşmasın diye miktar önce kırpılır.
            var units = _units - Int128.Min(remote, 2 * (Int128)_capacity + 1) * _period;
            _units = units < floor ? floor : (long)units;
        }
    }
}
