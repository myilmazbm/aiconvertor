namespace AiConvertor.Spi.Counters;

/// <summary>Politikaların paylaşılan sayaç deposu (MR-3, FR-4.8). Politikalar sayaçlara yalnız bu arayüzle erişir.</summary>
/// <remarks>
/// <para>
/// İstek yolunda çağrılır: senkron G/Ç yapmaz; yerel uygulama senkron tamamlanır. Her yöntemde <c>cost</c>
/// 1..Capacity (ya da 1..Limit) dışındaysa <see cref="ArgumentOutOfRangeException"/> fırlatılır; izin yoksa sayaç
/// değişmez. <see cref="CounterSyncMode.Strict"/>'i desteklemeyen uygulama <see cref="NotSupportedException"/> fırlatır.
/// </para>
/// <para>
/// Konumsal spec tiplerine alan eklenmez. Yeni algoritma ya da seçenek, yeni bir spec tipi ve varsayılan uygulaması
/// <see cref="NotSupportedException"/> fırlatan yeni bir arayüz üyesiyle Minor artışla gelir.
/// </para>
/// </remarks>
public interface ICounterStore
{
    /// <summary>Token bucket'tan <paramref name="cost"/> jeton almaya çalışır.</summary>
    ValueTask<CounterDecision> TryTakeAsync(CounterKey key, TokenBucketSpec spec, long cost,
        CancellationToken cancellationToken);

    /// <summary>Sabit pencere sayacını <paramref name="cost"/> kadar artırmaya çalışır.</summary>
    ValueTask<CounterDecision> TryIncrementAsync(CounterKey key, FixedWindowSpec spec, long cost,
        CancellationToken cancellationToken);

    /// <summary>Kayan pencere sayacını <paramref name="cost"/> kadar artırmaya çalışır (SPI 1.2).</summary>
    /// <remarks>
    /// <para>
    /// W = <c>Window.Ticks</c>. Pencereler Unix döneminin (1970-01-01T00:00:00Z) W katlarına hizalıdır:
    /// t = UTC an − Unix dönemi (tick), i = ⌊t / W⌋, e = t − i·W. p, i−1 penceresinin; c, i penceresinin sayacıdır.
    /// Tahmin E = ⌈p·(W − e) / W⌉ + c'dir; ara çarpım 64 biti aşabileceği için depo 128 bit ara hesap kullanır.
    /// </para>
    /// <para>
    /// E + cost ≤ Limit ise izin verilir ve c += cost olur; aksi halde sayaç değişmez. <c>Remaining</c> =
    /// max(0, Limit − E′); E′ karardan sonraki tahmindir. <c>Reset</c> = W − e, geçerli pencerenin bitmesine kalan
    /// süredir. <c>RetryAfter</c> izinde sıfırdır; retde, başka alım olmadığı varsayımıyla aynı maliyetin karşılanacağı
    /// en erken süredir: c + cost ≤ Limit ise max(1, (W − e) − ⌊(Limit − c − cost)·W / p⌋) tick, değilse
    /// (W − e) + max(0, W − ⌊(Limit − cost)·W / c⌋) tick.
    /// </para>
    /// <para>
    /// Aynı anahtara farklı <c>Window</c> gelirse iki pencerenin sayacı sıfırlanır ve sayım yeni pencereyle başlar;
    /// yalnız <c>Limit</c> değişirse sayımlar korunur.
    /// </para>
    /// <para>
    /// <c>Limit</c> ≥ 1; <c>Window</c> 1–86 400 sn ve tam saniye; <c>Limit × Window.Ticks</c> 64 bit'e sığar;
    /// <c>cost</c> 1..<c>Limit</c>. Aksi halde <see cref="ArgumentOutOfRangeException"/> fırlatılır.
    /// </para>
    /// <para>
    /// Varsayılan uygulama (üyeyi uygulamayan 1.1 depoları) <see cref="NotSupportedException"/>'ı dönen
    /// <see cref="ValueTask{TResult}"/> içinde değil, çağrı anında senkron fırlatır.
    /// </para>
    /// </remarks>
    /// <exception cref="NotSupportedException">Depo kayan pencereyi ya da <see cref="CounterSyncMode.Strict"/>'i desteklemiyor.</exception>
    ValueTask<CounterDecision> TryIncrementSlidingAsync(CounterKey key, SlidingWindowSpec spec, long cost,
        CancellationToken cancellationToken) =>
        throw new NotSupportedException("Sliding window counters are not supported by this counter store.");
}
