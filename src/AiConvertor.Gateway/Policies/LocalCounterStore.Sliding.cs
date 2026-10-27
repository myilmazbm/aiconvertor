using System.Collections.Concurrent;
using AiConvertor.Spi.Counters;

namespace AiConvertor.Gateway.Policies;

// Kayan pencere sayacı (SPI 1.2; ICounterStore.TryIncrementSlidingAsync, docs/politikalar.md "Sayaç deposu").
internal sealed partial class LocalCounterStore
{
    private static readonly TimeSpan MaxSlidingWindow = TimeSpan.FromSeconds(86_400);

    private readonly ConcurrentDictionary<CounterKey, SlidingEntry> _slidings = new();

    public ValueTask<CounterDecision> TryIncrementSlidingAsync(CounterKey key, SlidingWindowSpec spec, long cost,
        CancellationToken cancellationToken)
    {
        CheckSyncMode(spec.SyncMode, nameof(spec));
        var window = spec.Window.Ticks;
        if (spec.Limit < 1 || window < TimeSpan.TicksPerSecond || window > MaxSlidingWindow.Ticks
            || window % TimeSpan.TicksPerSecond != 0 || spec.Limit > long.MaxValue / window)
        {
            throw new ArgumentOutOfRangeException(nameof(spec),
                "Limit must be at least 1, Window must be whole seconds between 1 and 86400 and Limit × Window ticks must fit in 64 bits.");
        }

        CheckCost(cost, spec.Limit);
        var merge = spec.SyncMode == CounterSyncMode.LocalMerge && _attached ? this : null;
        CounterDecision decision;
        while (true)
        {
            var entry = GetEntry(_slidings, key, static (scope, k) => new SlidingEntry(scope, k));
            lock (entry)
            {
                if (!entry.Removed)
                {
                    decision = entry.Increment(spec.Limit, window, cost, UnixTicks(_timeProvider.GetUtcNow().UtcTicks),
                        merge);
                    break;
                }
            }
        }

        merge?.ObserveStale();
        return new ValueTask<CounterDecision>(decision);
    }

    // ⌊value / divisor⌋ ve negatif olmayan kalan (divisor > 0); Unix döneminden önceki anlar da doğru pencereye düşer.
    private static long FloorDiv(long value, long divisor, out long remainder)
    {
        var quotient = Math.DivRem(value, divisor, out remainder);
        if (remainder < 0)
        {
            quotient--;
            remainder += divisor;
        }

        return quotient;
    }

    private static long UnixTicks(long utcTicks) => utcTicks - DateTime.UnixEpoch.Ticks;

    /// <summary>
    /// Unix dönemine hizalı kayan pencere: i penceresinin yuvası c'yi, i − 1 penceresinin yuvası p'yi verir (yuvanın
    /// <see cref="WindowSlot.Count"/>'u; yuva yoksa 0). W tick'tir; kurulmamış giriş (W = 0) bitmiş sayılır. Tahmin
    /// E = ⌈p·(W − e) / W⌉ + c 128 bitle hesaplanır: birleştirmede yuvaya giren küresel toplam limiti aşabilir ve
    /// p·(W − e) 64 biti taşabilir.
    /// </summary>
    private sealed partial class SlidingEntry(ScopeState scope, CounterKey key) : Entry(scope, key)
    {
        private long _window;
        private long _index;
        private WindowSlot? _current;
        private WindowSlot? _previous;

        /// <param name="now">Unix döneminden bu yana geçen tick.</param>
        /// <param name="merge">Alım birleştirilecekse depo; yalnız yerel alımda null.</param>
        public CounterDecision Increment(long limit, long window, long cost, long now, LocalCounterStore? merge)
        {
            var index = FloorDiv(now, window, out var elapsed);
            var current = _current;
            if (current is null || _window != window)
            {
                // Kurulum ya da W değişimi (SB-14): eski W'nin pencereleri yeni hizalamada anlamsızdır. Yalnız Limit
                // değişirse sayımlar korunur.
                (_window, _index, _previous) = (window, index, null);
                current = _current = NewSlot(index);
            }
            else if (index > _index)
            {
                // i yuvası i − 1 olur; eski yuva nesnesi uçuştaki gönderimde kalabilir ve onayı ona yazılır (SB-5).
                _previous = index == _index + 1 ? current : null;
                _index = index;
                current = _current = NewSlot(index);
            }
            else if (index < _index)
            {
                // Saat geri gitti: geçerli pencerenin başındaymış gibi, önceki pencere tam ağırlıkla sayılır; fazladan
                // izin oluşmaz.
                elapsed = 0;
            }

            var left = window - elapsed;
            var previous = _previous?.Count ?? 0;
            var estimate = Estimate(previous, current.Count, left);
            var allowed = estimate + cost <= limit;
            if (allowed)
            {
                current.Own += cost;
                estimate += cost;
                if (merge is not null && !current.LocalOnly)
                {
                    merge.MarkDirty(this);
                }
            }

            return new CounterDecision(allowed, estimate >= limit ? 0 : (long)(limit - estimate),
                allowed ? TimeSpan.Zero : TimeSpan.FromTicks(RetryAfter(limit, cost, left, previous, current.Count)),
                TimeSpan.FromTicks(left));
        }

        /// <summary>Giriş <paramref name="now"/> anında silinebilir mi: now ≥ (i + 2)·W ise iki pencere de geçmiştir.</summary>
        public bool HasEnded(long now) => _window == 0 || FloorDiv(now, _window, out _) >= _index + 2;

        private WindowSlot NewSlot(long index)
        {
            var seconds = _window / TimeSpan.TicksPerSecond;
            return new WindowSlot(index * seconds, seconds);
        }

        // E = ⌈p·left / W⌉ + c; left = W − e.
        private Int128 Estimate(long previous, long current, long left)
        {
            var weighted = (Int128)previous * left;
            return (weighted + _window - 1) / _window + current;
        }

        // Başka alım olmadığı varsayımıyla aynı maliyetin karşılanacağı en erken süre (tick). Ret yalnız p > 0 iken
        // c + cost ≤ Limit olabilir; c + cost > Limit ise c ≥ 1'dir. Ara çarpımlar Limit × W'yi aşmaz.
        private long RetryAfter(long limit, long cost, long left, long previous, long current)
        {
            if (current <= limit - cost)
            {
                // Bu pencerede p'nin ağırlığı ⌈p·(W − e′) / W⌉ ≤ Limit − c − cost olunca.
                return Math.Max(1, left - (long)((Int128)(limit - current - cost) * _window / previous));
            }

            // Sonraki pencerede c, p olur; ⌈c·(W − e′) / W⌉ ≤ Limit − cost olunca.
            return left + Math.Max(0, _window - (long)((Int128)(limit - cost) * _window / current));
        }
    }
}
