using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.Extensions.Logging;

namespace AiConvertor.Policies.Traffic;

/// <summary>
/// concurrency-limit'in bölümlü göstergeleri (<c>key_by: client_ip</c> ya da <c>consumer</c>; docs/politikalar.md
/// "concurrency-limit"): kapsam (<c>ScopeKey</c>) başına bölüm → uçuştaki istek sayısı tablosu.
/// </summary>
/// <remarks>
/// Kapsam tablosunu politika örnekleri ve kiralar güçlü tutar; burada yalnız zayıf başvuru vardır (M2 gösterge deseni,
/// <see cref="ScopeTable"/>). Sıfıra inen bölüm silinir: bellek, uçuştaki bölüm sayısı ve kapsam tavanıyla sınırlıdır.
/// </remarks>
internal sealed partial class PartitionedGauges(ILogger logger)
{
    /// <summary>Kapsam başına en çok bölüm; sayaç deposunun kapsam sınırıyla aynıdır.</summary>
    internal const int MaxPartitionsPerScope = 25_000;

    /// <summary>Tavan doluyken yeni bölümlerin paylaştığı bölüm; <c>ip:</c> ve <c>consumer:</c> bölümleriyle çakışmaz.</summary>
    internal const string OverflowPartition = "*overflow*";

    private readonly ConcurrentDictionary<string, WeakReference<Scope>> _scopes = new(StringComparer.Ordinal);

    /// <summary>Kapsam girişlerinin sayısı; ölü girişler bir sonraki <see cref="Prune"/>'a dek sayılır.</summary>
    internal int ScopeCount => _scopes.Count;

    /// <summary>Kapsamın yaşayan tablosu; yoksa ya da hedefi toplanmışsa yeni tablo.</summary>
    public Scope For(string scopeKey) => ScopeTable.GetOrAdd(_scopes, scopeKey, () => new Scope(logger));

    /// <summary>Hedefi toplanmış kapsam girişlerini siler.</summary>
    public void Prune() => ScopeTable.Prune(_scopes);

    /// <summary>Kapsamın canlı bölüm sayısı (taşma bölümü dahil); yalnız testler içindir.</summary>
    internal int LivePartitions(string scopeKey) =>
        _scopes.TryGetValue(scopeKey, out var entry) && entry.TryGetTarget(out var scope) ? scope.LivePartitions : 0;

    // Kayıt istemci adresi, tüketici id'si ve kapsam taşımaz.
    [LoggerMessage(EventId = 1, EventName = "ConcurrencyPartitionOverflow", Level = LogLevel.Warning,
        Message = "Concurrency partition limit ({Limit}) reached for a scope; new partitions share one gauge.")]
    private static partial void LogOverflow(ILogger logger, int limit);

    /// <summary>Bir kapsamın bölüm göstergeleri. Kilit yalnız bu kapsamın isteklerince paylaşılır; kritik bölüm O(1)'dir.</summary>
    internal sealed class Scope(ILogger logger)
    {
        private readonly Lock _lock = new();
        private readonly Dictionary<string, long> _gauges = new(StringComparer.Ordinal);
        private bool _overflowLogged;

        /// <summary>Canlı bölüm sayısı (taşma bölümü dahil).</summary>
        internal int LivePartitions
        {
            get
            {
                lock (_lock)
                {
                    return _gauges.Count;
                }
            }
        }

        /// <summary>Bölümün uçuştaki istek sayısı; silinmiş bölümde 0. Yalnız testler içindir.</summary>
        internal long InFlight(string partition)
        {
            lock (_lock)
            {
                return _gauges.GetValueOrDefault(partition);
            }
        }

        /// <summary>
        /// Bölümün göstergesini <paramref name="limit"/>'i aşmadan bir artırır ve tam bir kez bırakan kirayı döndürür;
        /// gösterge sınırdaysa null. Tavan doluyken yeni bölüm <see cref="OverflowPartition"/>'ı aynı sınırla paylaşır.
        /// </summary>
        public IDisposable? TryAcquire(string partition, long limit)
        {
            var firstOverflow = false;
            var acquired = false;
            lock (_lock)
            {
                ref var inFlight = ref CollectionsMarshal.GetValueRefOrNullRef(_gauges, partition);
                if (Unsafe.IsNullRef(ref inFlight))
                {
                    // Taşma girişi, sayaç deposundaki gibi tavanı aşsa da kurulur ve kapsam başına tektir: bölüm seli
                    // belleği büyütmez ve yeni bölümler sınırı atlatamaz.
                    if (_gauges.Count >= MaxPartitionsPerScope)
                    {
                        partition = OverflowPartition;
                        firstOverflow = !_overflowLogged;
                        _overflowLogged = true;
                    }

                    inFlight = ref CollectionsMarshal.GetValueRefOrAddDefault(_gauges, partition, out _);
                }

                // Yeni giriş 0'dır ve limit en az 1'dir; boş giriş ret yolunda kalmaz.
                if (inFlight < limit)
                {
                    inFlight++;
                    acquired = true;
                }
            }

            if (firstOverflow)
            {
                LogOverflow(logger, MaxPartitionsPerScope);
            }

            return acquired ? new Lease(this, partition) : null;
        }

        private void Release(string partition)
        {
            lock (_lock)
            {
                // Kira yalnız başarılı alımdan sonra kurulur ve bir kez bırakır: giriş vardır ve en az 1'dir.
                ref var inFlight = ref CollectionsMarshal.GetValueRefOrNullRef(_gauges, partition);
                if (--inFlight == 0)
                {
                    _gauges.Remove(partition);
                }
            }
        }

        /// <summary>Bölüm anahtarını taşıyan kira; birden çok çağrı göstergeyi tam bir kez azaltır.</summary>
        private sealed class Lease(Scope scope, string partition) : IDisposable
        {
            private int _released;

            public void Dispose()
            {
                if (Interlocked.Exchange(ref _released, 1) == 0)
                {
                    scope.Release(partition);
                }
            }
        }
    }
}

/// <summary>
/// Kapsam başına zayıf başvurulu durum tablosu (M2 gösterge deseni, G-8). Durumu politika örnekleri ve kiralar güçlü
/// tutar; kapsam kullanımdan kalkınca GC'ye bırakılır ve girişi sonraki budama siler.
/// </summary>
internal static class ScopeTable
{
    /// <summary>Kapsamın yaşayan durumu; yoksa ya da hedefi toplanmışsa <paramref name="create"/> ile yenisi yazılır.</summary>
    public static T GetOrAdd<T>(ConcurrentDictionary<string, WeakReference<T>> table, string scopeKey, Func<T> create)
        where T : class
    {
        // Eşzamanlı kurulumlar aynı kapsam için tek durumda buluşsun: yazım yalnız görülen giriş hâlâ yerindeyse
        // başarılıdır, aksi halde yeniden okunur.
        while (true)
        {
            if (table.TryGetValue(scopeKey, out var current))
            {
                if (current.TryGetTarget(out var live))
                {
                    return live;
                }

                var replacement = create();
                if (table.TryUpdate(scopeKey, new WeakReference<T>(replacement), current))
                {
                    return replacement;
                }
            }
            else
            {
                var created = create();
                if (table.TryAdd(scopeKey, new WeakReference<T>(created)))
                {
                    return created;
                }
            }
        }
    }

    /// <summary>Hedefi toplanmış girişleri siler.</summary>
    public static void Prune<T>(ConcurrentDictionary<string, WeakReference<T>> table)
        where T : class
    {
        foreach (var entry in table)
        {
            // Değer eşleşmesiyle silinir: bu arada yeni durumla değiştirilmiş giriş korunur.
            if (!entry.Value.TryGetTarget(out _))
            {
                table.TryRemove(entry);
            }
        }
    }
}
