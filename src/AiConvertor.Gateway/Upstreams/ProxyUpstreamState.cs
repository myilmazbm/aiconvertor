using AiConvertor.Core.Configuration;

namespace AiConvertor.Gateway.Upstreams;

/// <summary>
/// Bir proxy'nin upstream düzeyi çalışma durumu: bulkhead uçuş sayacı (FR-2.7), yanıt ön okumasının proxy payı sayacı,
/// retry bütçesi (FR-2.6) ve devre açma tavanı Warning'inin hız sınırı (3G-5). Worker başınadır; <see cref="UpstreamStateRegistry"/>'de proxy kimliğiyle tutulur
/// ve snapshot takasını atlatır. İstek yolundadır; kilitsiz ve ayırmasızdır. Kurallar: docs/snapshot-bicimi.md → "Retry
/// bütçesi", "Bulkhead", "Devre kesici".
/// </summary>
internal sealed class ProxyUpstreamState
{
    private const long WindowTicks = UpstreamDefaults.RetryBudgetWindowSeconds * TimeSpan.TicksPerSecond;
    private const long NeverWarned = long.MinValue;

    /// <summary>
    /// Proxy'nin yanıt ön okumasında ayrılmış bayt (proxy payı; <see cref="Forwarding.ReadAheadBudget"/>). Alanı yalnız
    /// bütçe <see cref="Interlocked"/> ile değiştirir; alan olması <c>ref</c> ile CAS içindir.
    /// </summary>
    internal long ReadAheadBytes;

    private int _inFlight;
    private long _window;
    private int _successes;
    private int _retries;
    private long _cappedWarningTicks = NeverWarned;

    /// <summary>Upstream'e şu an iletilen istek sayısı.</summary>
    public int InFlight => Volatile.Read(ref _inFlight);

    /// <summary>Yalnız testler: geçerli penceredeki başarılı istek sayısı.</summary>
    internal int Successes => Volatile.Read(ref _successes);

    /// <summary>Yalnız testler: geçerli pencerede bütçeden alınan yeniden deneme sayısı.</summary>
    internal int Retries => Volatile.Read(ref _retries);

    /// <summary>Uçuştaki istek sayısı <paramref name="limit"/>'in altındaysa bir artırır ve true döner; beklemez.</summary>
    public bool TryEnter(int limit)
    {
        while (true)
        {
            var current = Volatile.Read(ref _inFlight);
            if (current >= limit)
            {
                return false;
            }

            if (Interlocked.CompareExchange(ref _inFlight, current + 1, current) == current)
            {
                return true;
            }
        }
    }

    /// <summary><see cref="TryEnter"/>'in true dönüşünü bırakır; her girişe tam bir kez çağrılır.</summary>
    public void Exit() => Interlocked.Decrement(ref _inFlight);

    /// <summary>
    /// Pencerenin bütçesinden bir yeniden deneme birimi alır. İzin <c>3 + successes × percent / 100</c>'dür (tam sayı
    /// bölmesi); alınan birim sayısı izne ulaştıysa false döner.
    /// </summary>
    public bool TryAcquireRetry(int percent, DateTimeOffset now)
    {
        Advance(now);
        var allowed = UpstreamDefaults.RetryBudgetMinimumPerWindow + (long)Volatile.Read(ref _successes) * percent / 100;
        while (true)
        {
            var retries = Volatile.Read(ref _retries);
            if (retries >= allowed)
            {
                return false;
            }

            if (Interlocked.CompareExchange(ref _retries, retries + 1, retries) == retries)
            {
                return true;
            }
        }
    }

    /// <summary>
    /// Başarılı isteği pencereye yazar. Yalnız yeniden deneyebilen rotada çağrılır; yeniden denemesiz proxy'de sayaç
    /// boş kalır.
    /// </summary>
    public void RecordSuccess(DateTimeOffset now)
    {
        Advance(now);
        Interlocked.Increment(ref _successes);
    }

    /// <summary>
    /// Ortak tavan yüzünden açılmayan devrenin Warning'i yazılabilir mi: upstream başına dakikada en çok bir Warning
    /// (3G-5). Önceki Warning'den bu yana en az bir dakika geçtiyse anı yazar ve true döner; eşzamanlı çağrılardan yalnız
    /// biri kazanır. Saat geri giderse yeni an önceki Warning'den bir dakika sonrasına ulaşana dek false döner.
    /// </summary>
    public bool TryEnterCircuitCappedWarning(DateTimeOffset now)
    {
        var last = Volatile.Read(ref _cappedWarningTicks);
        var ticks = now.UtcTicks;
        return (last == NeverWarned || ticks - last >= TimeSpan.TicksPerMinute)
            && Interlocked.CompareExchange(ref _cappedWarningTicks, ticks, last) == last;
    }

    // Pencereler epoch'a hizalıdır; indeks değişince CAS'ı kazanan iş parçacığı sayaçları sıfırlar. Kilit yoktur;
    // pencere sınırında eşzamanlı artışların bir kısmının yeni pencereye ya da sıfırlamaya kaybolması kabul edilir.
    private void Advance(DateTimeOffset now)
    {
        var index = now.UtcTicks / WindowTicks;
        var current = Volatile.Read(ref _window);
        if (index != current && Interlocked.CompareExchange(ref _window, index, current) == current)
        {
            Volatile.Write(ref _successes, 0);
            Volatile.Write(ref _retries, 0);
        }
    }
}
