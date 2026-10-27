using AiConvertor.Core.Configuration;

namespace AiConvertor.Gateway.Upstreams;

/// <summary>
/// Upstream'in hedef durumuna uygulanan, varsayılanları çözülmüş ayarlar. Derlemede upstream başına bir kez kurulur ve
/// <see cref="TargetState"/> çağrılarına verilir; ayar değişikliği böylece sonraki revizyonda mevcut duruma hemen
/// uygulanır. İki alan da null ise hedef yalnız aktif sağlık bayrağıyla ve kilitsiz çalışır.
/// </summary>
/// <param name="Passive">Pasif health check; <c>health_check.passive</c> yoksa null.</param>
/// <param name="Circuit">Adres başına devre kesici; <c>circuit_breaker</c> yoksa null.</param>
internal readonly record struct TargetPolicy(ResolvedPassive? Passive, ResolvedCircuit? Circuit)
{
    /// <summary>Upstream'in ayarlarını <see cref="UpstreamDefaults"/> ile tamamlar.</summary>
    public static TargetPolicy Resolve(Upstream upstream)
    {
        ArgumentNullException.ThrowIfNull(upstream);

        ResolvedPassive? passive = null;
        if (upstream.HealthCheck?.Passive is { } p)
        {
            passive = new ResolvedPassive(
                p.FailureThreshold ?? UpstreamDefaults.PassiveFailureThreshold,
                TimeSpan.FromSeconds(p.ReactivationSeconds ?? UpstreamDefaults.PassiveReactivationSeconds));
        }

        ResolvedCircuit? circuit = null;
        if (upstream.CircuitBreaker is { } c)
        {
            var defaultThreshold = c.ThresholdType == CircuitThresholdType.Count
                ? UpstreamDefaults.CircuitCountThreshold
                : UpstreamDefaults.CircuitPercentThreshold;
            circuit = new ResolvedCircuit(
                TimeSpan.FromSeconds(c.WindowSeconds ?? UpstreamDefaults.CircuitWindowSeconds),
                c.ThresholdType,
                c.Threshold ?? defaultThreshold,
                UpstreamDefaults.CircuitMinimumRequests,
                TimeSpan.FromSeconds(c.SleepSeconds ?? UpstreamDefaults.CircuitSleepSeconds),
                c.HalfOpen ?? UpstreamDefaults.CircuitHalfOpen);
        }

        return new TargetPolicy(passive, circuit);
    }
}

/// <summary>Pasif health check: ardışık <paramref name="FailureThreshold"/> hatada hedef süreyle dışlanır.</summary>
internal sealed record ResolvedPassive(int FailureThreshold, TimeSpan Reactivation);

/// <summary>
/// Adres başına devre kesici (FR-2.4, Simple mod). <paramref name="Threshold"/> count tipinde hata sayısı, percent
/// tipinde hata yüzdesidir; percent tipinde pencerede en az <paramref name="MinimumRequests"/> istek gerekir.
/// </summary>
internal sealed record ResolvedCircuit(
    TimeSpan Window,
    CircuitThresholdType Type,
    int Threshold,
    int MinimumRequests,
    TimeSpan Sleep,
    bool HalfOpen);
