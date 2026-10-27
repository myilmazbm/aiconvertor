using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using AiConvertor.Core.Sync;
using AiConvertor.Spi.Counters;
using Microsoft.Extensions.Logging;

namespace AiConvertor.Gateway.Policies;

/// <summary>
/// <see cref="ICounterStore"/>'un süreç belleğindeki uygulaması (MR-3, FR-4.8; docs/politikalar.md "Sayaç deposu").
/// Hesap tam sayılıdır ve yöntemler senkron tamamlanır. Giriş sayısı depo geneli ve kapsam (<see cref="CounterKey.Scope"/>)
/// başına, kapsam sayısı depo geneli sınırlıdır. Dolu kovalar, penceresi bitmiş girişler ve girişi kalmayan kapsamlar
/// arka planda süpürülür. <see cref="CounterSyncMode.LocalMerge"/> sayaçları, birleştirme bağlanınca
/// (<see cref="ICounterExchange"/>; LocalCounterStore.Merge.cs) küresel toplamlarla karar verir; bağlanmadan önce
/// <see cref="CounterSyncMode.Local"/> gibi işlenir.
/// </summary>
internal sealed partial class LocalCounterStore : ICounterStore, IDisposable
{
    public const int DefaultMaxEntries = 100_000;
    public const int DefaultMaxEntriesPerScope = 25_000;

    /// <summary>
    /// Kapsam tavanı (2G-1). Girişi kalmayan kapsam silindiği için yaşayan her kapsamın en az bir girişi vardır; tavan
    /// meşru yapılandırmada depo giriş sınırından önce dolmaz.
    /// </summary>
    public const int DefaultMaxScopes = DefaultMaxEntries;

    public const string OverflowPartition = "*";
    public static readonly TimeSpan SweepInterval = TimeSpan.FromSeconds(10);

    /// <summary>Taşma logunda kapsam değerinin en çok bu kadar karakteri yazılır.</summary>
    internal const int MaxLoggedScopeLength = 128;

    private const string StoreLimit = "store";
    private const string ScopeLimit = "scope";

    private readonly TimeProvider _timeProvider;
    private readonly int _maxEntries;
    private readonly int _maxEntriesPerScope;
    private readonly int _maxScopes;
    private readonly ILogger? _logger;
    private readonly ConcurrentDictionary<CounterKey, BucketEntry> _buckets = new();
    private readonly ConcurrentDictionary<CounterKey, WindowEntry> _windows = new();

    // Girişi kalmayan kapsam durumu süpürmede silinir. ConcurrentDictionary.Count bütün kilitleri aldığı için kapsam
    // sayısı ayrıca tutulur.
    private readonly ConcurrentDictionary<string, ScopeState> _scopes = new(StringComparer.Ordinal);
    private readonly ITimer _sweepTimer;
    private int _count;
    private int _scopeCount;
    private int _scopeLimitWarned;
    private int _sweeping;

    /// <param name="timeProvider">Saat.</param>
    /// <param name="logger">Taşma ve birleştirme logları; null ise log yazılmaz.</param>
    /// <param name="meterFactory">Birleştirme metriklerinin fabrikası; null ise metrik üretilmez.</param>
    public LocalCounterStore(TimeProvider timeProvider, ILogger<LocalCounterStore>? logger = null,
        IMeterFactory? meterFactory = null)
        : this(timeProvider, DefaultMaxEntries, DefaultMaxEntriesPerScope, logger, meterFactory: meterFactory)
    {
    }

    internal LocalCounterStore(TimeProvider timeProvider, int maxEntries,
        int maxEntriesPerScope = DefaultMaxEntriesPerScope, ILogger? logger = null, int maxScopes = DefaultMaxScopes,
        IMeterFactory? meterFactory = null)
    {
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxEntries, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxEntriesPerScope, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxScopes, 1);
        _timeProvider = timeProvider;
        _maxEntries = maxEntries;
        _maxEntriesPerScope = maxEntriesPerScope;
        _maxScopes = maxScopes;
        _logger = logger;

        // Tekil, ilk çözüldüğü isteğin yürütme bağlamında kurulabilir; zamanlayıcı o bağlamı süreç boyunca tutmasın.
        var restoreFlow = !ExecutionContext.IsFlowSuppressed();
        if (restoreFlow)
        {
            ExecutionContext.SuppressFlow();
        }

        try
        {
            _sweepTimer = timeProvider.CreateTimer(static state => ((LocalCounterStore)state!).Sweep(), this,
                SweepInterval, SweepInterval);
        }
        finally
        {
            if (restoreFlow)
            {
                ExecutionContext.RestoreFlow();
            }
        }

        // Göstergelerin geri çağrıları depoyu okur; alanlar kurulduktan sonra yayımlanır.
        if (meterFactory is not null)
        {
            (_mergedBatches, _dropped) = CreateMergeInstruments(meterFactory);
        }
    }

    /// <summary>Kova, sabit pencere ve kayan pencere girişlerinin toplamı; taşma girişleri dahildir.</summary>
    internal int Count => Volatile.Read(ref _count);

    /// <summary>Yaşayan kapsam durumlarının sayısı.</summary>
    internal int ScopeCount => Volatile.Read(ref _scopeCount);

    /// <summary>
    /// Kapsamın kova, sabit pencere ve kayan pencere girişlerinin toplamı; taşma girişleri dahildir. Görülmemiş ya da
    /// silinmiş kapsam için 0.
    /// </summary>
    internal int CountOf(string scope) => _scopes.TryGetValue(scope, out var state) ? Volatile.Read(ref state.Count) : 0;

    public ValueTask<CounterDecision> TryTakeAsync(CounterKey key, TokenBucketSpec spec, long cost,
        CancellationToken cancellationToken)
    {
        CheckSyncMode(spec.SyncMode, nameof(spec));
        var period = spec.RefillPeriod.Ticks;
        if (spec.Capacity < 1 || period < 1 || spec.Capacity > long.MaxValue / period)
        {
            throw new ArgumentOutOfRangeException(nameof(spec),
                "Capacity must be at least 1, RefillPeriod must be positive and Capacity × RefillPeriod ticks must fit in 64 bits.");
        }

        CheckCost(cost, spec.Capacity);

        // Gönderimin expires_at'i (now + RefillPeriod) sayaç ömrünü aşamaz; daha uzun dolum süreli kova yalnız yereldir.
        var merge = spec.SyncMode == CounterSyncMode.LocalMerge && _attached && period <= MaxMergedRefillPeriod.Ticks
            ? this
            : null;
        CounterDecision decision;
        while (true)
        {
            var entry = GetEntry(_buckets, key, static (scope, k) => new BucketEntry(scope, k));
            lock (entry)
            {
                if (!entry.Removed)
                {
                    decision = entry.Take(spec.Capacity, period, cost, _timeProvider.GetTimestamp(), _timeProvider,
                        merge);
                    break;
                }
            }
        }

        merge?.ObserveStale();
        return new ValueTask<CounterDecision>(decision);
    }

    public ValueTask<CounterDecision> TryIncrementAsync(CounterKey key, FixedWindowSpec spec, long cost,
        CancellationToken cancellationToken)
    {
        CheckSyncMode(spec.SyncMode, nameof(spec));
        if (spec.Limit < 1 || spec.Window is < QuotaWindow.Minute or > QuotaWindow.Month)
        {
            throw new ArgumentOutOfRangeException(nameof(spec), "Limit must be at least 1 and Window must be defined.");
        }

        CheckCost(cost, spec.Limit);
        var merge = spec.SyncMode == CounterSyncMode.LocalMerge && _attached ? this : null;
        CounterDecision decision;
        while (true)
        {
            var entry = GetEntry(_windows, key, static (scope, k) => new WindowEntry(scope, k));
            lock (entry)
            {
                if (!entry.Removed)
                {
                    decision = entry.Increment(spec.Limit, spec.Window, cost, _timeProvider.GetUtcNow().UtcTicks, merge);
                    break;
                }
            }
        }

        merge?.ObserveStale();
        return new ValueTask<CounterDecision>(decision);
    }

    public void Dispose() => _sweepTimer.Dispose();

    /// <summary>
    /// Log değeri için kapsamı kaçışlar (2G-1): U+0020–U+007E dışındaki her karakter <c>?</c> olur; 128 karakterden uzun
    /// değerin ilk 128 karakterine <c>…</c> eklenir. Kapsam eklentiden gelebilir; satır sonu ya da denetim karakteri
    /// sahte log satırı üretemez.
    /// </summary>
    internal static string SanitizeScope(string scope)
    {
        var truncated = scope.Length > MaxLoggedScopeLength;
        if (!truncated && !scope.AsSpan().ContainsAnyExceptInRange(' ', '~'))
        {
            return scope;
        }

        return string.Create(truncated ? MaxLoggedScopeLength + 1 : scope.Length, scope, static (span, value) =>
        {
            var length = Math.Min(value.Length, MaxLoggedScopeLength);
            for (var i = 0; i < length; i++)
            {
                span[i] = value[i] is >= ' ' and <= '~' ? value[i] : '?';
            }

            if (span.Length > length)
            {
                span[length] = '…';
            }
        });
    }

    private static void CheckSyncMode(CounterSyncMode mode, string paramName)
    {
        if (mode == CounterSyncMode.Strict)
        {
            throw new NotSupportedException("Strict counter synchronization is not supported by the local store.");
        }

        if (mode is not (CounterSyncMode.Local or CounterSyncMode.LocalMerge))
        {
            throw new ArgumentOutOfRangeException(paramName, "Counter sync mode is not defined.");
        }
    }

    private static void CheckCost(long cost, long max)
    {
        if (cost < 1 || cost > max)
        {
            throw new ArgumentOutOfRangeException(nameof(cost), "Cost must be between 1 and the capacity or limit.");
        }
    }

    // Negatif olmayan a ve pozitif b için ⌈a / b⌉; sonuç 64 bite sığmalıdır. Kova birleştirme borcuyla eksiye inebildiği
    // için farklar 128 bitlidir; 64 bite sığan değer 64 bitle bölünür.
    private static long CeilDiv(Int128 a, long b)
    {
        if (a <= long.MaxValue)
        {
            var value = (long)a;
            return value / b + (value % b == 0 ? 0 : 1);
        }

        return (long)(a / b + (a % b == 0 ? 0 : 1));
    }

    // Yer önce ayrılır; eşzamanlı eklemeler de sınırı aşamaz.
    private static bool TryReserve(ref int count, int max)
    {
        if (Volatile.Read(ref count) >= max)
        {
            return false;
        }

        if (Interlocked.Increment(ref count) <= max)
        {
            return true;
        }

        Interlocked.Decrement(ref count);
        return false;
    }

    // Var olan girişe gelen istek kapsam kilidine dokunmaz. Yeni giriş kapsam kilidi altında kurulur; süpürme girişi
    // kalmamış kapsamı aynı kilit altında siler. Silinmiş kapsama giriş eklenmez, çağıran kapsamı yeniden alır.
    private TEntry GetEntry<TEntry>(ConcurrentDictionary<CounterKey, TEntry> map, CounterKey key,
        Func<ScopeState, CounterKey, TEntry> create)
        where TEntry : Entry
    {
        if (map.TryGetValue(key, out var entry))
        {
            return entry;
        }

        while (true)
        {
            var scope = GetScope(key.Scope);
            lock (scope.Gate)
            {
                if (!scope.Removed)
                {
                    return AddEntry(map, key, scope, create);
                }
            }
        }
    }

    // Kapsam kilidi tutulurken çağrılır.
    private TEntry AddEntry<TEntry>(ConcurrentDictionary<CounterKey, TEntry> map, CounterKey key, ScopeState scope,
        Func<ScopeState, CounterKey, TEntry> create)
        where TEntry : Entry
    {
        // Kilidi beklerken aynı anahtarı başka bir çağıran kurmuş olabilir.
        if (map.TryGetValue(key, out var entry))
        {
            return entry;
        }

        // Sınırlardan biri doluyken yeni anahtarlar kapsamın taşma girişini paylaşır: anahtar seli belleği büyütmez ve
        // limiti atlatamaz. Kapsam sınırı bir politikanın selini kendi kapsamında tutar; başka kapsamlar etkilenmez.
        // Taşma girişi sınırı aşsa da kurulur; kapsam ve sayaç türü başına tektir.
        if (TryReserveEntry(scope) is { } limit)
        {
            WarnOnce(key.Scope, scope, limit);
            key = key with { Partition = OverflowPartition };
            if (map.TryGetValue(key, out entry))
            {
                return entry;
            }

            Interlocked.Increment(ref _count);
            Interlocked.Increment(ref scope.Count);
        }

        // Kapsam kilidi aynı anahtarın eşzamanlı kurulumunu sıralar. GetOrAdd yine de kaybederse ayrılan yer iki sayaçtan
        // da geri alınır (2T-3).
        var created = create(scope, key);
        entry = map.GetOrAdd(key, created);
        if (!ReferenceEquals(entry, created))
        {
            Interlocked.Decrement(ref _count);
            Interlocked.Decrement(ref scope.Count);
        }

        return entry;
    }

    // Tavan doluyken yeni kapsam reddedilir (fail-closed; hat 500 ERR-500 verir). Ortak bir taşma kapsamı seçilmedi:
    // pencere türü değişince sayaç sıfırlandığı için farklı pencereli politikalar birbirinin sayacını sıfırlardı.
    private ScopeState GetScope(string scopeKey)
    {
        if (_scopes.TryGetValue(scopeKey, out var scope))
        {
            return scope;
        }

        if (!TryReserve(ref _scopeCount, _maxScopes))
        {
            // Aynı kapsamı başka bir çağıran az önce kurmuş olabilir.
            if (_scopes.TryGetValue(scopeKey, out scope))
            {
                return scope;
            }

            WarnScopeLimitOnce();
            throw new InvalidOperationException("Counter store scope limit reached.");
        }

        var created = new ScopeState();
        scope = _scopes.GetOrAdd(scopeKey, created);
        if (!ReferenceEquals(scope, created))
        {
            Interlocked.Decrement(ref _scopeCount);
        }

        return scope;
    }

    // Önce depo, sonra kapsam ayrılır; kapsam ayırması başarısızsa depo ayırması geri alınır. Yer ayrılamazsa taşmaya yol
    // açan sınırın türü döner.
    private string? TryReserveEntry(ScopeState scope)
    {
        if (!TryReserve(ref _count, _maxEntries))
        {
            return StoreLimit;
        }

        if (TryReserve(ref scope.Count, _maxEntriesPerScope))
        {
            return null;
        }

        Interlocked.Decrement(ref _count);
        return ScopeLimit;
    }

    // Kayıt yalnız kaçışlanmış kapsamı ve sınır türünü taşır; bölüm değeri (istemci adresi) kişisel veridir ve yazılmaz
    // (MR-11).
    private void WarnOnce(string scopeKey, ScopeState scope, string limit)
    {
        if (_logger is not null && Volatile.Read(ref scope.Warned) == 0
            && Interlocked.CompareExchange(ref scope.Warned, 1, 0) == 0)
        {
            LogOverflow(_logger, SanitizeScope(scopeKey), limit);
        }
    }

    // Kayıt kapsam değerini yazmaz: reddedilen kapsamlar sınırsız sayıda ve eklentiden gelebilir.
    private void WarnScopeLimitOnce()
    {
        if (_logger is not null && Volatile.Read(ref _scopeLimitWarned) == 0
            && Interlocked.CompareExchange(ref _scopeLimitWarned, 1, 0) == 0)
        {
            LogScopeLimit(_logger, _maxScopes);
        }
    }

    private void Sweep()
    {
        if (Interlocked.Exchange(ref _sweeping, 1) != 0)
        {
            return;
        }

        try
        {
            // Bekleyen birleştirme miktarı olan kova en çok RefillPeriod korunur; sonra miktar atılır (Mİ-2). Pencerelerin
            // bekleyen miktarı pencere bitince anlamsızdır ve sayılmaz.
            var timestamp = _timeProvider.GetTimestamp();
            RemoveWhere(_buckets, entry => entry.IsSweepable(timestamp, _timeProvider), entry =>
            {
                if (entry.HasPending)
                {
                    _dropped?.Add(1, DroppedExpired);
                }
            });
            var utcNow = _timeProvider.GetUtcNow().UtcTicks;
            RemoveWhere(_windows, entry => entry.HasEnded(utcNow));
            var unixNow = utcNow - DateTime.UnixEpoch.Ticks;
            RemoveWhere(_slidings, entry => entry.HasEnded(unixNow));

            // Girişlerden sonra: bu süpürmede boşalan kapsamlar da silinir.
            RemoveEmptyScopes();
        }
        finally
        {
            Volatile.Write(ref _sweeping, 0);
        }
    }

    // Silme protokolü: karar girişin kilidi altında verilir ve Removed kurulur. Kilidi sonra alan çağıran girişi yeniden
    // arar; silinen girişe yapılan alım kaybolmaz ve fazladan izin oluşmaz. Silinen kova dolu, pencere bitmiştir;
    // yeniden kurulan giriş aynı durumdan başlar.
    private void RemoveWhere<TEntry>(ConcurrentDictionary<CounterKey, TEntry> map, Func<TEntry, bool> removable,
        Action<TEntry>? removed = null)
        where TEntry : Entry
    {
        foreach (var pair in map)
        {
            // Bir TimeProvider (ör. FakeTimeProvider) vadesi gelen zamanlayıcıyı zaman okunurken, okuyan iş parçacığında
            // çalıştırabilir. Süpürme o zaman bir çağıranın giriş kilidi içindedir ve Monitor yeniden girişe izin verir;
            // kullanımdaki giriş atlanır.
            if (Monitor.IsEntered(pair.Value))
            {
                continue;
            }

            lock (pair.Value)
            {
                if (pair.Value.Removed || !removable(pair.Value))
                {
                    continue;
                }

                // Taşma girişleri dahil her silme iki sayacı da azaltır; yer açılınca kapsamın yeni anahtarları yeniden
                // kendi girişini alır.
                pair.Value.Removed = true;
                if (map.TryRemove(pair))
                {
                    Interlocked.Decrement(ref _count);
                    Interlocked.Decrement(ref pair.Value.Scope.Count);
                    removed?.Invoke(pair.Value);
                }
            }
        }
    }

    // Kapsamın giriş sayısı yalnız kapsam kilidi altında artar. Kilit altında 0 görülen kapsamın hiçbir sözlükte girişi
    // yoktur; silinince kapsam tavanında yer açılır.
    private void RemoveEmptyScopes()
    {
        foreach (var pair in _scopes)
        {
            var scope = pair.Value;
            if (Volatile.Read(ref scope.Count) != 0 || scope.Gate.IsHeldByCurrentThread)
            {
                continue;
            }

            lock (scope.Gate)
            {
                if (scope.Removed || Volatile.Read(ref scope.Count) != 0)
                {
                    continue;
                }

                scope.Removed = true;
                if (_scopes.TryRemove(pair))
                {
                    Interlocked.Decrement(ref _scopeCount);
                }
            }
        }
    }

    [LoggerMessage(EventId = 1, EventName = "CounterStoreOverflow", Level = LogLevel.Warning,
        Message = "Counter store limit reached for scope {Scope} ({Limit} limit); "
            + "new partitions share the overflow counter.")]
    private static partial void LogOverflow(ILogger logger, string scope, string limit);

    [LoggerMessage(EventId = 2, EventName = "CounterStoreScopeLimit", Level = LogLevel.Warning,
        Message = "Counter store scope limit ({Limit}) reached; new scopes are rejected.")]
    private static partial void LogScopeLimit(ILogger logger, int limit);

    /// <summary>
    /// Kapsamın giriş sayısı (taşma dahil), taşma uyarısının yazılıp yazılmadığı ve silinme durumu. Giriş kurulumu ve
    /// kapsamın silinmesi <see cref="Gate"/> altında yapılır.
    /// </summary>
    private sealed class ScopeState
    {
        public int Count;
        public int Warned;

        public Lock Gate { get; } = new();

        public bool Removed { get; set; }
    }

    /// <summary>
    /// Kova, sabit pencere ya da kayan pencere girişi. Sayım alanları, <see cref="Removed"/> ve <see cref="Dirty"/>
    /// girişin kilidi altında okunur ve yazılır.
    /// </summary>
    private abstract class Entry(ScopeState scope, CounterKey key)
    {
        public ScopeState Scope { get; } = scope;

        /// <summary>Sözlükteki anahtar; taşma girişinde bölüm <see cref="OverflowPartition"/>'dır.</summary>
        public CounterKey Key { get; } = key;

        /// <summary>Anahtar birleştirme kümesinde mi (<see cref="CounterReportRules.IsMergeableKey"/>); anahtar değişmez.</summary>
        public bool Mergeable { get; } = CounterReportRules.IsMergeableKey(key.Scope, key.Partition);

        public bool Removed { get; set; }

        /// <summary>Giriş kirli kuyrukta mı.</summary>
        public bool Dirty { get; set; }

        /// <summary>
        /// Gönderilmemiş miktarları gönderime ekler ve uçuşa taşır. Gönderime sığmayan ya da sonraki gönderime kalan
        /// miktar varsa true döner; giriş kuyruğa geri eklenir.
        /// </summary>
        public abstract bool Freeze(ReportBuilder builder);

        /// <summary>Ortam değişimi: önceki ortamın alımları raporlanmaz ve kararı etkilemez (MR-4).</summary>
        public abstract void ResetMerge();
    }

    /// <summary>
    /// Token bucket. 1 jeton = P birim (P = RefillPeriod tick'i); kova en çok C × P birim tutar ve geçen her tick'te C
    /// birim dolar. Böylece dolum ve süreler tam sayıyla, yuvarlama hatası birikmeden hesaplanır. Birleştirme borcu kovayı
    /// en çok −C × P birime indirebilir; bu yüzden farklar 128 bitle hesaplanır.
    /// </summary>
    private sealed partial class BucketEntry(ScopeState scope, CounterKey key) : Entry(scope, key)
    {
        private long _capacity;
        private long _period;
        private long _units;
        private long _last;

        /// <param name="merge">Alım birleştirilecekse depo; yalnız yerel alımda null.</param>
        public CounterDecision Take(long capacity, long period, long cost, long now, TimeProvider timeProvider,
            LocalCounterStore? merge)
        {
            if (_period == 0)
            {
                (_capacity, _period, _units, _last) = (capacity, period, capacity * period, now);
            }
            else
            {
                Refill(now, timeProvider);
                if (_capacity != capacity || _period != period)
                {
                    // Takasla değişen spec: tam jetonlar (borç dahil) korunur ve yeni kapasiteyle kırpılır.
                    _units = Math.Clamp(_units / _period, -capacity, capacity) * period;
                    (_capacity, _period) = (capacity, period);
                }
            }

            var price = cost * period;
            var allowed = _units >= price;
            if (allowed)
            {
                _units -= price;
                Taken(cost, now, timeProvider, merge);
            }

            return new CounterDecision(allowed, Math.Max(0, _units / period),
                allowed ? TimeSpan.Zero : TimeSpan.FromTicks(CeilDiv((Int128)price - _units, capacity)),
                TimeSpan.FromTicks(CeilDiv((Int128)capacity * period - _units, capacity)));
        }

        /// <summary>Kova <paramref name="now"/> anında dolu mu; kurulmamış giriş dolu sayılır.</summary>
        public bool IsFull(long now, TimeProvider timeProvider)
        {
            var missing = (Int128)_capacity * _period - _units;
            return missing <= 0 || timeProvider.GetElapsedTime(_last, now).Ticks >= CeilDiv(missing, _capacity);
        }

        private void Refill(long now, TimeProvider timeProvider)
        {
            var elapsed = timeProvider.GetElapsedTime(_last, now).Ticks;
            if (elapsed <= 0)
            {
                return;
            }

            _last = now;
            var missing = (Int128)_capacity * _period - _units;
            if (missing > 0)
            {
                // Karşılaştırma bölmeyle yapılır; dolmamışsa elapsed × C < missing'dir ve sonuç 64 bite sığar.
                _units = elapsed >= CeilDiv(missing, _capacity)
                    ? _capacity * _period
                    : (long)(_units + (Int128)elapsed * _capacity);
            }
        }
    }

    /// <summary>
    /// UTC'ye hizalı sabit pencere. Bitiş UTC tick'idir; kurulmamış giriş (0) bitmiş sayılır. Geçerli pencere bir yuvadır
    /// (<see cref="WindowSlot"/>); karar sayacı yuvanın <see cref="WindowSlot.Count"/>'udur.
    /// </summary>
    private sealed partial class WindowEntry(ScopeState scope, CounterKey key) : Entry(scope, key)
    {
        private QuotaWindow _window;
        private long _end;
        private WindowSlot? _slot;

        /// <param name="merge">Alım birleştirilecekse depo; yalnız yerel alımda null.</param>
        public CounterDecision Increment(long limit, QuotaWindow window, long cost, long now, LocalCounterStore? merge)
        {
            // Limit değişikliği sayacı korur; pencere türü değişirse sayaç yeni pencereyle başlar. Yeni pencere yeni yuva
            // nesnesidir: uçuştaki gönderimde kalan eski yuvaya gelen onay yeni pencereyi etkilemez (Mİ-4).
            var slot = _slot;
            if (slot is null || now >= _end || _window != window)
            {
                var start = Start(now, window);
                (_window, _end) = (window, End(start, window));
                slot = _slot = new WindowSlot(UnixSeconds(start), (_end - start) / TimeSpan.TicksPerSecond);
            }

            // Limit düşürülmüşse ya da küresel toplam limiti aşmışsa fark eksi olur ve ret verilir.
            var allowed = cost <= limit - slot.Count;
            if (allowed)
            {
                slot.Own += cost;
                if (merge is not null && !slot.LocalOnly)
                {
                    merge.MarkDirty(this);
                }
            }

            var reset = TimeSpan.FromTicks(_end - now);
            return new CounterDecision(allowed, Math.Max(0, limit - slot.Count), allowed ? TimeSpan.Zero : reset, reset);
        }

        public bool HasEnded(long now) => now >= _end;

        // DateTime tick'lerinin başlangıcı gece yarısıdır; dakika, saat ve gün sınırları tick katlarıdır.
        private static long Start(long now, QuotaWindow window)
        {
            switch (window)
            {
                case QuotaWindow.Minute:
                    return now / TimeSpan.TicksPerMinute * TimeSpan.TicksPerMinute;
                case QuotaWindow.Hour:
                    return now / TimeSpan.TicksPerHour * TimeSpan.TicksPerHour;
                case QuotaWindow.Day:
                    return now / TimeSpan.TicksPerDay * TimeSpan.TicksPerDay;
                default:
                    var utc = new DateTime(now, DateTimeKind.Utc);
                    return new DateTime(utc.Year, utc.Month, 1, 0, 0, 0, DateTimeKind.Utc).Ticks;
            }
        }

        private static long End(long start, QuotaWindow window) => window switch
        {
            QuotaWindow.Minute => start + TimeSpan.TicksPerMinute,
            QuotaWindow.Hour => start + TimeSpan.TicksPerHour,
            QuotaWindow.Day => start + TimeSpan.TicksPerDay,
            _ => new DateTime(start, DateTimeKind.Utc).AddMonths(1).Ticks,
        };
    }
}
