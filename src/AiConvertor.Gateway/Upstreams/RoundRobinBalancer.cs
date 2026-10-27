namespace AiConvertor.Gateway.Upstreams;

/// <summary>
/// Hedefleri sırayla seçer: n. çağrı (0'dan) <c>(startOffset + n) mod count</c> indeksini döndürür. Ağırlıklar yok
/// sayılır. Sayaç atomik artırıldığı için eşzamanlı çağrılar da her turda her hedefi tam bir kez alır.
/// </summary>
internal sealed class RoundRobinBalancer : ILoadBalancer
{
    private readonly int _count;
    private readonly int _startOffset;
    private long _counter;

    /// <param name="count">Hedef sayısı; en az 1.</param>
    /// <param name="startOffset">İlk <see cref="Next"/> çağrısının döndüreceği indeks; [0, count) aralığında.</param>
    public RoundRobinBalancer(int count, int startOffset)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(count);
        ArgumentOutOfRangeException.ThrowIfNegative(startOffset);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(startOffset, count);
        _count = count;
        _startOffset = startOffset;
    }

    public int Next()
    {
        var n = Interlocked.Increment(ref _counter) - 1;
        return (int)((ulong)(_startOffset + n) % (ulong)_count);
    }
}
