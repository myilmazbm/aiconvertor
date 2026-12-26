using System.Collections.Concurrent;
using AiConvertor.Gateway.Snapshots;

namespace AiConvertor.Gateway.Upstreams;

/// <summary>
/// Hedef durumlarının, bağlantı kapılarının (<see cref="ConnectionGate"/>) ve proxy düzeyi upstream durumlarının
/// (<see cref="ProxyUpstreamState"/>: bulkhead ve retry bütçesi) süreç geneli kaydı; snapshot takasından etkilenmez. Hedef
/// ve kapı anahtarı <c>(proxy id, hedef URL)</c>'dir ve URL'nin sondaki '/' karakterleri kırpılır: aynı upstream'de iki kez
/// yazılan adres tek durumu ve tek kapıyı paylaşır. Proxy durumunun anahtarı proxy kimliğidir. Derleme
/// <see cref="GetOrAdd"/>, <see cref="GetOrAddConnectionGate"/> ve <see cref="GetOrAddProxy"/> ile mevcut durumu alır; her
/// takastan sonra kayıt etkin snapshot'la uzlaştırılır ve etkin snapshot'ta olmayan anahtarlar silinir (undeploy
/// temizliği). İstek yolu kayda erişmez (MR-2).
/// </summary>
internal sealed class UpstreamStateRegistry : ISnapshotObserver
{
    private readonly ConcurrentDictionary<(string ProxyId, string Url), TargetState> _states = new();
    private readonly ConcurrentDictionary<(string ProxyId, string Url), ConnectionGate> _gates = new();
    private readonly ConcurrentDictionary<string, ProxyUpstreamState> _proxies = new(StringComparer.Ordinal);
    private readonly TimeProvider _timeProvider;

    /// <param name="timeProvider">
    /// Kapıdaki beklemenin saati; DI kayıtlı saati verir. Null ise (yalnız testler) sistem saatidir.
    /// </param>
    public UpstreamStateRegistry(TimeProvider? timeProvider = null) =>
        _timeProvider = timeProvider ?? TimeProvider.System;

    /// <summary>Kayıtlı hedef durumu sayısı.</summary>
    public int Count => _states.Count;

    /// <summary>Kayıtlı bağlantı kapısı sayısı.</summary>
    public int ConnectionGateCount => _gates.Count;

    /// <summary>Kayıtlı proxy düzeyi durum sayısı.</summary>
    public int ProxyCount => _proxies.Count;

    /// <summary>Anahtarın durumunu döndürür; yoksa yenisini kaydeder. Yalnız derlemede çağrılır.</summary>
    public TargetState GetOrAdd(string proxyId, string url)
    {
        ArgumentNullException.ThrowIfNull(proxyId);
        ArgumentNullException.ThrowIfNull(url);
        return _states.GetOrAdd((proxyId, url.TrimEnd('/')), static _ => new TargetState());
    }

    /// <summary>
    /// Anahtarın bağlantı kapısını döndürür; yoksa <paramref name="limit"/> sınırlı yenisini kaydeder. Var olan kapının
    /// sınırı değişmez: yeni sınır ancak snapshot etkinleşince (<see cref="OnSwapped"/>) geçerli olur. Yalnız derlemede
    /// çağrılır.
    /// </summary>
    public ConnectionGate GetOrAddConnectionGate(string proxyId, string url, int limit)
    {
        ArgumentNullException.ThrowIfNull(proxyId);
        ArgumentNullException.ThrowIfNull(url);
        return _gates.GetOrAdd((proxyId, url.TrimEnd('/')), static (_, arg) => new ConnectionGate(arg.limit, arg.time),
            (limit, time: _timeProvider));
    }

    /// <summary>Proxy'nin upstream düzeyi durumunu döndürür; yoksa yenisini kaydeder. Yalnız derlemede çağrılır.</summary>
    public ProxyUpstreamState GetOrAddProxy(string proxyId)
    {
        ArgumentNullException.ThrowIfNull(proxyId);
        return _proxies.GetOrAdd(proxyId, static _ => new ProxyUpstreamState());
    }

    /// <summary>
    /// Kaydı etkin snapshot'ın hedef durumu, kapı ve proxy durumu nesnelerinden, nesne başvurusuyla yeniden kurar ve eksik
    /// anahtarları siler. Derleme ile takas arasında çalışan bir uzlaştırmanın sildiği anahtar, o derlemenin snapshot'ı takas
    /// edilince aynı nesneyle yeniden kaydedilir; kayıtla etkin snapshot ayrışmaz. Kapılara etkin sınır yazılır ve açılan
    /// yerler bekleyenlere verilir. Silinen kapıda bekleyen istek o kapıda biter.
    /// </summary>
    public void OnSwapped(CompiledSnapshot current)
    {
        ArgumentNullException.ThrowIfNull(current);

        var live = new HashSet<(string ProxyId, string Url)>();
        var liveGates = new HashSet<(string ProxyId, string Url)>();
        var liveProxies = new HashSet<string>(StringComparer.Ordinal);
        foreach (var upstream in current.Upstreams)
        {
            _proxies[upstream.ProxyId] = upstream.ProxyState;
            liveProxies.Add(upstream.ProxyId);
            for (var i = 0; i < upstream.Primaries.Count; i++)
            {
                Register(live, upstream.ProxyId, upstream.Destinations[i], upstream.Primaries[i]);
            }

            foreach (var failover in upstream.Failovers)
            {
                Register(live, upstream.ProxyId, failover.Url, failover.State);
            }

            if (upstream.MaxConnections is { } limit)
            {
                foreach (var (url, gate) in upstream.ConnectionGates)
                {
                    var key = (upstream.ProxyId, url);
                    _gates[key] = gate;
                    liveGates.Add(key);
                    gate.SetLimit(limit);
                }
            }
        }

        RemoveStale(_states, live);
        RemoveStale(_gates, liveGates);
        RemoveStale(_proxies, liveProxies);
    }

    private static void RemoveStale<TKey, TValue>(ConcurrentDictionary<TKey, TValue> entries, HashSet<TKey> live)
        where TKey : notnull
    {
        foreach (var pair in entries)
        {
            if (!live.Contains(pair.Key))
            {
                entries.TryRemove(pair.Key, out _);
            }
        }
    }

    private void Register(HashSet<(string ProxyId, string Url)> live, string proxyId, string url, TargetState state)
    {
        var key = (proxyId, url);
        _states[key] = state;
        live.Add(key);
    }
}
