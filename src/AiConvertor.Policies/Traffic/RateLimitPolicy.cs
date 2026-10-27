using System.Text.Json;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Errors;
using AiConvertor.Policies.Configuration;
using AiConvertor.Spi.Counters;
using AiConvertor.Spi.Policies;
using Microsoft.Extensions.DependencyInjection;

namespace AiConvertor.Policies.Traffic;

/// <summary>
/// <c>rate-limit</c>: token bucket ya da kayan pencere hız sınırı (FR-4.1, FR-4.8; docs/politikalar.md "rate-limit").
/// </summary>
/// <remarks>
/// <see cref="ICounterStore"/> yalnız <see cref="Create"/>'te çözülür: doğrulama çalışma servisi olmayan host'ta
/// (kontrol düzlemi) da çalışır; depo kayıtlı değilse kurulum fail-closed başarısız olur (docs/eklenti-spi.md).
/// </remarks>
internal sealed class RateLimitPolicyFactory(IServiceProvider services) : IPolicyFactory
{
    internal const long MaxLimit = 1_000_000;
    internal const long MaxPeriodSeconds = 86_400;

    public string Type => "rate-limit";

    public PolicyCategory Category => PolicyCategory.Traffic;

    public PolicyBodyAccess BodyAccess => PolicyBodyAccess.None;

    public IReadOnlyList<ConfigError> Validate(JsonElement config, string configPath) =>
        Read(config, configPath, out _, out _, out _, out _).Errors;

    public IPolicy Create(JsonElement config, PolicyCreateContext context)
    {
        if (Read(config, "$", out var sliding, out var limit, out var periodSeconds, out var options).HasErrors)
        {
            throw new InvalidOperationException("Policy config is invalid.");
        }

        return new RateLimitPolicy(services.GetRequiredService<ICounterStore>(), context.PolicyId, context.ScopeKey,
            sliding, limit, periodSeconds, options);
    }

    private static PolicyConfigReader Read(JsonElement config, string path, out bool sliding, out long limit,
        out long periodSeconds, out CounterOptions options)
    {
        var reader = new PolicyConfigReader();
        sliding = false;
        limit = periodSeconds = 0;
        options = default;
        if (!reader.BeginObject(config, path, ["algorithm", "limit", "period_seconds", "key_by", "sync_mode"]))
        {
            return reader;
        }

        // limit ≤ 10⁶ ve period_seconds ≤ 86 400 olduğundan limit × pencere (tick) 64 bit'e sığar; kayan pencerenin
        // SPI argüman kuralı ayrıca denetlenmez.
        var algorithm = reader.ReadEnum(config, path, "algorithm", ["token_bucket", "sliding_window"], [], "token_bucket");
        sliding = string.Equals(algorithm, "sliding_window", StringComparison.Ordinal);
        limit = reader.ReadInt64(config, path, "limit", 1, MaxLimit, defaultValue: null);
        periodSeconds = reader.ReadInt64(config, path, "period_seconds", 1, MaxPeriodSeconds, defaultValue: null);
        options = CounterOptions.Read(reader, config, path);
        return reader;
    }
}

/// <summary>
/// İstek başına bir birim tüketir: token bucket'ta bir jeton alır, kayan pencerede sayacı bir artırır. Ret 429
/// <c>ERR-202</c> ve iki algoritmada aynı biçimli sınır aşımı başlıklarıdır.
/// </summary>
/// <remarks>Deponun istisnası yutulmaz: hat onu 500 <c>ERR-500</c> yapar (fail-closed).</remarks>
internal sealed class RateLimitPolicy(ICounterStore store, string policyId, string scope, bool sliding, long limit,
    long periodSeconds, CounterOptions options) : IPolicy
{
    // Spec'ler değer tipidir ve kurulumda hazırlanır; istek yolunda yalnız bölüm metni ayrılır (key_by client_ip ya da
    // consumer). Yalnız algoritmanın spec'i kullanılır.
    private readonly TokenBucketSpec _bucket = new(limit, TimeSpan.FromSeconds(periodSeconds), options.SyncMode);
    private readonly SlidingWindowSpec _window = new(limit, TimeSpan.FromSeconds(periodSeconds), options.SyncMode);

    public async ValueTask<PolicyOutcome> OnRequestAsync(PolicyContext context, CancellationToken cancellationToken)
    {
        var key = options.Key(scope, context);
        var decision = sliding
            ? await store.TryIncrementSlidingAsync(key, _window, 1, cancellationToken).ConfigureAwait(false)
            : await store.TryTakeAsync(key, _bucket, 1, cancellationToken).ConfigureAwait(false);
        return decision.Allowed
            ? PolicyOutcome.Continue
            : PolicyOutcome.Reject(GatewayErrors.RateLimitExceeded,
                RateLimitHeaders.Create(policyId, limit, periodSeconds, decision.Remaining, decision.RetryAfter));
    }
}
