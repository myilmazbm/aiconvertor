using System.Text.Json;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Errors;
using AiConvertor.Policies.Configuration;
using AiConvertor.Spi.Counters;
using AiConvertor.Spi.Policies;
using Microsoft.Extensions.DependencyInjection;

namespace AiConvertor.Policies.Traffic;

/// <summary><c>quota</c>: UTC'ye hizalı sabit takvim penceresi (FR-4.1, FR-4.8; docs/politikalar.md "quota").</summary>
/// <remarks>
/// Sabit pencere, mimari §4.2'deki kalıcı kota pencereleriyle uyumludur. <see cref="ICounterStore"/> yalnız
/// <see cref="Create"/>'te çözülür (bkz. <see cref="RateLimitPolicyFactory"/>).
/// </remarks>
internal sealed class QuotaPolicyFactory(IServiceProvider services, TimeProvider timeProvider) : IPolicyFactory
{
    internal const long MaxLimit = 1_000_000_000;

    public string Type => "quota";

    public PolicyCategory Category => PolicyCategory.Traffic;

    public PolicyBodyAccess BodyAccess => PolicyBodyAccess.None;

    public IReadOnlyList<ConfigError> Validate(JsonElement config, string configPath) =>
        Read(config, configPath, out _, out _, out _).Errors;

    public IPolicy Create(JsonElement config, PolicyCreateContext context)
    {
        if (Read(config, "$", out var limit, out var window, out var options).HasErrors)
        {
            throw new InvalidOperationException("Policy config is invalid.");
        }

        return new QuotaPolicy(services.GetRequiredService<ICounterStore>(), timeProvider, context.PolicyId,
            context.ScopeKey, limit, window, options);
    }

    private static PolicyConfigReader Read(JsonElement config, string path, out long limit, out QuotaWindow window,
        out CounterOptions options)
    {
        var reader = new PolicyConfigReader();
        limit = 0;
        window = default;
        options = default;
        if (!reader.BeginObject(config, path, ["algorithm", "limit", "window", "key_by", "sync_mode"]))
        {
            return reader;
        }

        reader.ReadEnum(config, path, "algorithm", ["fixed_window"], [], "fixed_window");
        limit = reader.ReadInt64(config, path, "limit", 1, MaxLimit, defaultValue: null);
        window = reader.ReadEnum(config, path, "window", ["minute", "hour", "day", "month"], [], defaultValue: null) switch
        {
            "minute" => QuotaWindow.Minute,
            "hour" => QuotaWindow.Hour,
            "day" => QuotaWindow.Day,
            _ => QuotaWindow.Month,
        };
        options = CounterOptions.Read(reader, config, path);
        return reader;
    }
}

/// <summary>İstek başına sayacı bir artırır; ret 429 <c>ERR-203</c> ve sınır aşımı başlıklarıdır.</summary>
internal sealed class QuotaPolicy(ICounterStore store, TimeProvider timeProvider, string policyId, string scope,
    long limit, QuotaWindow window, CounterOptions options) : IPolicy
{
    private const long SecondsPerDay = 86_400;

    private readonly FixedWindowSpec _spec = new(limit, window, options.SyncMode);

    public async ValueTask<PolicyOutcome> OnRequestAsync(PolicyContext context, CancellationToken cancellationToken)
    {
        var decision = await store.TryIncrementAsync(options.Key(scope, context), _spec, 1, cancellationToken)
            .ConfigureAwait(false);
        return decision.Allowed
            ? PolicyOutcome.Continue
            : PolicyOutcome.Reject(GatewayErrors.QuotaExceeded,
                RateLimitHeaders.Create(policyId, limit, WindowSeconds(), decision.Remaining, decision.RetryAfter));
    }

    /// <summary>Pencerenin saniyesi; ay, içinde bulunulan UTC ayının gün sayısıyla hesaplanır.</summary>
    internal long WindowSeconds() => window switch
    {
        QuotaWindow.Minute => 60,
        QuotaWindow.Hour => 3_600,
        QuotaWindow.Day => SecondsPerDay,
        _ => DaysInCurrentUtcMonth() * SecondsPerDay,
    };

    private int DaysInCurrentUtcMonth()
    {
        var now = timeProvider.GetUtcNow();
        return DateTime.DaysInMonth(now.Year, now.Month);
    }
}
