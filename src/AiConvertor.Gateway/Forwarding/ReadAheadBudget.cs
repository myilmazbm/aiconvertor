using AiConvertor.Gateway.Upstreams;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// Yanıt ön okumasının (<see cref="ResponseReadAhead"/>) Worker genelindeki bellek bütçesi (FR-2.10, FR-2.7; M9c planı
/// ONAY-3). Ayırma hem genel kapasiteden hem proxy payından (<c>capacity / proxyShareDivisor</c>) yapılır: tek proxy
/// bütçeyi tüketemez. Proxy'nin kullanımı <see cref="ProxyUpstreamState.ReadAheadBytes"/>'tadır. Kilitsiz ve ayırmasızdır;
/// DI'da tekildir. Kurallar: docs/snapshot-bicimi.md → "Bulkhead".
/// </summary>
internal sealed class ReadAheadBudget
{
    /// <summary>Ürünün bütçesi (bayt; 32 MiB).</summary>
    public const long DefaultCapacityBytes = 33_554_432;

    /// <summary>Ürünün proxy payı böleni: pay bütçenin dörtte biridir (8 MiB).</summary>
    public const int ProxyShareDivisor = 4;

    private long _inUse;

    public ReadAheadBudget(long capacity, int proxyShareDivisor)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(capacity);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(proxyShareDivisor);
        Capacity = capacity;
        ProxyShare = capacity / proxyShareDivisor;
    }

    /// <summary>Genel kapasite (bayt).</summary>
    public long Capacity { get; }

    /// <summary>Bir proxy'nin en çok ayırabileceği bayt.</summary>
    public long ProxyShare { get; }

    /// <summary>Şu an ayrılmış bayt (bütün proxy'ler).</summary>
    public long InUse => Volatile.Read(ref _inUse);

    /// <summary>
    /// <paramref name="bytes"/> baytı proxy payından ve genel kapasiteden ayırır. Biri yetmezse hiçbir şey ayrılmaz ve
    /// false döner; beklemez. Her true dönüş <see cref="Return"/> ile tam bir kez geri verilir.
    /// </summary>
    public bool TryReserve(ProxyUpstreamState proxy, long bytes)
    {
        ArgumentNullException.ThrowIfNull(proxy);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(bytes);
        if (!TryAdd(ref proxy.ReadAheadBytes, bytes, ProxyShare))
        {
            return false;
        }

        if (TryAdd(ref _inUse, bytes, Capacity))
        {
            return true;
        }

        // Genel kapasite doluydu: proxy payındaki geçici ayırma geri alınır.
        Interlocked.Add(ref proxy.ReadAheadBytes, -bytes);
        return false;
    }

    /// <summary><see cref="TryReserve"/>'in ayırdığını geri verir.</summary>
    public void Return(ProxyUpstreamState proxy, long bytes)
    {
        ArgumentNullException.ThrowIfNull(proxy);
        Interlocked.Add(ref proxy.ReadAheadBytes, -bytes);
        Interlocked.Add(ref _inUse, -bytes);
    }

    // Sayaç limit'i aşmayacaksa artırır; eşzamanlı ayırmalar CAS ile sıralanır.
    private static bool TryAdd(ref long counter, long bytes, long limit)
    {
        while (true)
        {
            var current = Volatile.Read(ref counter);
            if (current > limit - bytes)
            {
                return false;
            }

            if (Interlocked.CompareExchange(ref counter, current + bytes, current) == current)
            {
                return true;
            }
        }
    }
}
