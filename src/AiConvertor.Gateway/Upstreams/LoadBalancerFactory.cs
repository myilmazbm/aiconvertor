using AiConvertor.Core.Configuration;

namespace AiConvertor.Gateway.Upstreams;

/// <summary>
/// Snapshot'taki algoritmaya göre dengeleyici kurar. Sıralı dengeleyiciler rastgele bir başlangıç ofsetiyle kurulur
/// (FR-2.2): her Worker farklı bir noktadan başladığı için deploy sonrası ilk istekler aynı hedefe yığılmaz.
/// </summary>
internal static class LoadBalancerFactory
{
    /// <summary>
    /// Hedef sayısı <paramref name="weights"/> uzunluğudur; boş liste <see cref="ArgumentException"/> verir. Ağırlıklar
    /// yalnız <see cref="LoadBalancingAlgorithm.Weighted"/>'da kullanılır. <paramref name="random"/> null ise
    /// <see cref="Random.Shared"/> kullanılır; ofset için üreteçten tam bir sayı çekilir.
    /// </summary>
    public static ILoadBalancer Create(LoadBalancingAlgorithm algorithm, IReadOnlyList<int> weights,
        Random? random = null)
    {
        ArgumentNullException.ThrowIfNull(weights);
        var count = weights.Count;
        if (count == 0)
        {
            throw new ArgumentException("At least one target is required.", nameof(weights));
        }

        var r = random ?? Random.Shared;
        switch (algorithm)
        {
            case LoadBalancingAlgorithm.RoundRobin:
                return new RoundRobinBalancer(count, r.Next(count));
            case LoadBalancingAlgorithm.Weighted:
                var sequence = WeightedBalancer.BuildSequence(weights);
                return new WeightedBalancer(sequence, r.Next(sequence.Length));
            case LoadBalancingAlgorithm.Random:
                return new RandomBalancer(count, random);
            default:
                throw new ArgumentOutOfRangeException(nameof(algorithm), "Unknown load balancing algorithm.");
        }
    }
}
