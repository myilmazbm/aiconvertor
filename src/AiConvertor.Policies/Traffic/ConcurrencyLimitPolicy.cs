using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Text.Json;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Errors;
using AiConvertor.Policies.Configuration;
using AiConvertor.Spi.Policies;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AiConvertor.Policies.Traffic;

/// <summary>
/// <c>concurrency-limit</c>: Worker süreci başına uçuştaki istekleri sınırlar; <c>key_by</c> verilmişse sınır istemci
/// ağı ya da tüketici bölümü başınadır (FR-4.1; docs/politikalar.md "concurrency-limit").
/// </summary>
/// <remarks>
/// Gösterge paylaşılan sayaç değildir ve <c>ICounterStore</c>'a girmez; MR-3'ün "yalnız ICounterStore" kuralı
/// paylaşılan sayaçlar içindir. Küme geneli üst sınır <c>limit × Worker sayısı</c>'dır.
/// </remarks>
/// <param name="logger">Bölüm taşması uyarısı; loglama kaydı olmayan host'ta (ör. yalnız doğrulama) yazılmaz.</param>
internal sealed class ConcurrencyLimitPolicyFactory(ILogger<ConcurrencyLimitPolicyFactory>? logger = null) : IPolicyFactory
{
    internal const long MaxLimit = 100_000;

    // Göstergeyi politika örnekleri ve uçuştaki kiralar güçlü tutar: takasta yeniden kurulan örnek, eski örnek ya da
    // kira yaşadıkça aynı göstergeyi alır ve uçuştaki istekler sayılmaya devam eder. Kapsam kullanımdan kalkınca
    // gösterge GC'ye bırakılır; girişi sonraki Create budar (G-8). SPI'ye emeklilik arayüzü gerekmez. Bölümlü
    // göstergeler aynı desenle ayrı tablodadır.
    private readonly ConcurrentDictionary<string, WeakReference<StrongBox<long>>> _gauges = new(StringComparer.Ordinal);
    private readonly PartitionedGauges _partitions = new(logger ?? (ILogger)NullLogger.Instance);

    public string Type => "concurrency-limit";

    public PolicyCategory Category => PolicyCategory.Traffic;

    public PolicyBodyAccess BodyAccess => PolicyBodyAccess.None;

    /// <summary>Bölümsüz gösterge girişlerinin sayısı; ölü girişler bir sonraki <see cref="Create"/>'e dek sayılır.</summary>
    internal int GaugeCount => _gauges.Count;

    /// <summary>Bölümlü kapsam girişlerinin sayısı; ölü girişler bir sonraki <see cref="Create"/>'e dek sayılır.</summary>
    internal int PartitionedScopeCount => _partitions.ScopeCount;

    /// <summary>Kapsamın canlı bölüm sayısı (taşma bölümü dahil); yalnız testler içindir.</summary>
    internal int LivePartitions(string scopeKey) => _partitions.LivePartitions(scopeKey);

    public IReadOnlyList<ConfigError> Validate(JsonElement config, string configPath) =>
        Read(config, configPath, out _, out _).Errors;

    public IPolicy Create(JsonElement config, PolicyCreateContext context)
    {
        if (Read(config, "$", out var limit, out var keyBy).HasErrors)
        {
            throw new InvalidOperationException("Policy config is invalid.");
        }

        // Durum budamadan önce alınır ve örnekte tutulur. Create seyrektir ve istek yolunda değildir; tam tarama
        // burada kabul edilebilir.
        IPolicy policy = keyBy == CounterKeyBy.None
            ? new ConcurrencyLimitPolicy(limit,
                ScopeTable.GetOrAdd(_gauges, context.ScopeKey, static () => new StrongBox<long>()))
            : new PartitionedConcurrencyLimitPolicy(limit, keyBy, _partitions.For(context.ScopeKey));
        ScopeTable.Prune(_gauges);
        _partitions.Prune();
        return policy;
    }

    private static PolicyConfigReader Read(JsonElement config, string path, out long limit, out CounterKeyBy keyBy)
    {
        var reader = new PolicyConfigReader();
        limit = 0;
        keyBy = CounterKeyBy.None;
        if (!reader.BeginObject(config, path, ["limit", "key_by"]))
        {
            return reader;
        }

        limit = reader.ReadInt64(config, path, "limit", 1, MaxLimit, defaultValue: null);
        keyBy = CounterOptions.ReadKeyBy(reader, config, path);
        return reader;
    }
}

/// <summary>
/// Bölümsüz mod (<c>key_by: none</c>, M2): kullanım yerinin tek göstergesi. Ret 429 <c>ERR-204</c> ve yalnız
/// <c>Retry-After: 1</c>'dir; RateLimit alanlarının karşılığı yoktur.
/// </summary>
internal sealed class ConcurrencyLimitPolicy(long limit, StrongBox<long> gauge) : IPolicy
{
    internal static readonly PolicyOutcome Rejected =
        PolicyOutcome.Reject(GatewayErrors.ConcurrencyLimitExceeded, [new("Retry-After", "1")]);

    internal long InFlight => Interlocked.Read(ref gauge.Value);

    public ValueTask<PolicyOutcome> OnRequestAsync(PolicyContext context, CancellationToken cancellationToken)
    {
        if (Interlocked.Increment(ref gauge.Value) > limit)
        {
            Interlocked.Decrement(ref gauge.Value);
            return new(Rejected);
        }

        return Hold(context, new Lease(gauge));
    }

    /// <summary>
    /// Kirayı yanıtın bitişine bağlar: yanıt tamamlanınca ya da istek iptal edilince bırakılır; sonraki bir politikanın
    /// reddi de bırakmayı engellemez. Kayıt başarısız olursa gösterge sızmasın diye kira hemen bırakılır.
    /// </summary>
    internal static ValueTask<PolicyOutcome> Hold(PolicyContext context, IDisposable lease)
    {
        try
        {
            context.HttpContext.Response.RegisterForDispose(lease);
        }
        catch
        {
            lease.Dispose();
            throw;
        }

        return new(PolicyOutcome.Continue);
    }

    private sealed class Lease(StrongBox<long> gauge) : IDisposable
    {
        private int _released;

        // Birden çok çağrı göstergeyi tam bir kez azaltır.
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0)
            {
                Interlocked.Decrement(ref gauge.Value);
            }
        }
    }
}

/// <summary>
/// Bölümlü mod (<c>key_by: client_ip</c> ya da <c>consumer</c>): sınır bölüm başınadır; bölüm rate-limit'inkiyle
/// aynı biçimdedir. Ret ve bırakma bölümsüz modla aynıdır.
/// </summary>
internal sealed class PartitionedConcurrencyLimitPolicy(long limit, CounterKeyBy keyBy, PartitionedGauges.Scope gauges)
    : IPolicy
{
    /// <summary>Bölümün uçuştaki istek sayısı; yalnız testler içindir.</summary>
    internal long InFlight(string partition) => gauges.InFlight(partition);

    public ValueTask<PolicyOutcome> OnRequestAsync(PolicyContext context, CancellationToken cancellationToken)
    {
        var lease = gauges.TryAcquire(CounterOptions.Partition(keyBy, context), limit);
        return lease is null ? new(ConcurrencyLimitPolicy.Rejected) : ConcurrencyLimitPolicy.Hold(context, lease);
    }
}
