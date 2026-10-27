namespace AiConvertor.Gateway.Upstreams;

/// <summary>
/// Her çağrıda hedefi tek düze rastgele seçer; ağırlıklar yok sayılır. Varsayılan üreteç thread-safe
/// <see cref="Random.Shared"/>'dır. Verilen <see cref="Random"/> örneği thread-safe değildir; yalnız tek iş parçacıklı
/// deterministik testler içindir.
/// </summary>
internal sealed class RandomBalancer : ILoadBalancer
{
    private readonly int _count;
    private readonly Random _random;

    /// <param name="count">Hedef sayısı; en az 1.</param>
    /// <param name="random">Rastgele üreteç; null ise <see cref="Random.Shared"/>.</param>
    public RandomBalancer(int count, Random? random = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(count);
        _count = count;
        _random = random ?? Random.Shared;
    }

    public int Next() => _random.Next(_count);
}
