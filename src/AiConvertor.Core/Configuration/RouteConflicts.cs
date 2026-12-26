using System.Globalization;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace AiConvertor.Core.Configuration;

/// <summary>Bir ortamın rota çakışmaları (K-040 (h)).</summary>
/// <param name="Total">Kaybeden endpoint sayısı; <paramref name="Items"/>'ın sınırından etkilenmez.</param>
/// <param name="Items">Snapshot sırasıyla ilk çakışmalar.</param>
/// <param name="LosingProxyIds">Kaybeden proxy'lerin kimlikleri; tekrarsız, snapshot sırasıyla ve sınırsız.</param>
public sealed record RouteConflictResult(
    int Total, IReadOnlyList<RouteConflictItem> Items, IReadOnlyList<string> LosingProxyIds);

/// <summary>
/// Kaybeden endpoint ve onun isteklerini alan endpoint; yollar <c>$.proxies[i].endpoints[j]</c> biçimindedir. Rota yolu,
/// host ve başlık değeri taşınmaz: çözülmüş host secret bir değişkenden gelebilir (MR-11).
/// </summary>
public sealed record RouteConflictItem(string ProxyId, string Path, string WinnerProxyId, string WinnerPath);

/// <summary>
/// Rota çakışması hesabı (FR-1.3, K-040 (h)): farklı proxy'lerin iki rotası aynı yol anahtarını, ortak bir host'u, aynı
/// başlık kümesini ve ortak bir metodu taşırsa çakışır; istekler snapshot'ta önce gelen proxy'ye gider. Hesap saftır:
/// doğrulamaz, değişken çözmez ve G/Ç yapmaz. Farklı metinli joker ve desenlerin ve farklı başlık kümelerinin ortak
/// isteklerini göstermez.
/// </summary>
public static class RouteConflicts
{
    // Metot listesi boş olan endpoint'in yuvası; metotların yuvaları (MethodBit'in bit sırası, 0–7) ondan öncedir. Açık
    // liste, tüm metotları kabul eden rotadan önce seçilir (K-040 (e) 4); bu yüzden ikisi çakışmaz ve yuvaları ayrıdır.
    private const int AllMethodsSlot = 8;

    // Bir rotanın en çok yol anahtarı: tam yol ve üst yol (K-040 (h) 1).
    private const int PathKeysPerRoute = 2;

    private const int EndOfChain = -1;

    /// <summary>
    /// Çakışmaları hesaplar. Kaybeden her endpoint tek girdidir; kazananı, onunla çakışan endpoint'lerden snapshot
    /// sırasında ilk olandır.
    /// </summary>
    /// <param name="resolved">Değişkenleri çözülmüş ve doğrulamadan geçmiş snapshot.</param>
    /// <param name="maxItems">En çok girdi sayısı; 0 yalnız toplamı ve kaybeden proxy'leri verir.</param>
    /// <exception cref="ArgumentNullException"><paramref name="resolved"/> null.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxItems"/> negatif.</exception>
    public static RouteConflictResult Compute(ConfigSnapshot resolved, int maxItems) => Compute(resolved, maxItems, out _);

    /// <summary>
    /// Yalnız testler içindir (InternalsVisibleTo): <paramref name="peakOwners"/>, aynı anda yaşayan sahip girdisi
    /// sayısının en büyüğüdür.
    /// </summary>
    internal static RouteConflictResult Compute(ConfigSnapshot resolved, int maxItems, out int peakOwners)
    {
        ArgumentNullException.ThrowIfNull(resolved);
        ArgumentOutOfRangeException.ThrowIfNegative(maxItems);
        if (resolved.Proxies.Count < 2)
        {
            peakOwners = 0;
            return new RouteConflictResult(0, [], []);
        }

        var winners = Winners(resolved, out peakOwners);
        var total = 0;
        var items = new List<RouteConflictItem>();
        var losingProxyIds = new List<string>();
        for (var i = 0; i < winners.Length; i++)
        {
            var proxyId = resolved.Proxies[i].Id;
            for (var j = 0; j < winners[i].Length; j++)
            {
                if (winners[i][j] is not { } winner)
                {
                    continue;
                }

                total++;
                if (losingProxyIds.Count == 0 || !string.Equals(losingProxyIds[^1], proxyId, StringComparison.Ordinal))
                {
                    losingProxyIds.Add(proxyId);
                }

                if (items.Count < maxItems)
                {
                    items.Add(new RouteConflictItem(proxyId, EndpointPath(i, j),
                        resolved.Proxies[winner.Proxy].Id, EndpointPath(winner.Proxy, winner.Endpoint)));
                }
            }
        }

        return new RouteConflictResult(total, items, losingProxyIds);
    }

    /// <summary>
    /// Yalnız testler içindir (InternalsVisibleTo): en az iki farklı proxy'nin taşıdığı yol anahtarları. Bütün anahtarları
    /// birlikte tutar; bu yüzden <c>Compute</c> onu çağırmaz.
    /// </summary>
    internal static IReadOnlySet<RoutePathKey> SharedPathKeys(ConfigSnapshot resolved) =>
        SharedGroups(resolved).SelectMany(group => group.Keys).ToHashSet();

    /// <summary>
    /// En az iki farklı proxy'nin taşıdığı yol anahtarları ve taleplerinin snapshot sırasıyla konumları. Öğe, özeti aynı
    /// olan anahtarlardır: çoğunlukla tek anahtar, özet çakışmasında daha çok. Dizi tembeldir ve verdiği öğeleri biriktirmez;
    /// yol metni bellekte yalnız kendi öğesiyle yaşar.
    /// </summary>
    internal static IEnumerable<IReadOnlyDictionary<RoutePathKey, List<(int Proxy, int Endpoint)>>> SharedGroups(
        ConfigSnapshot resolved)
    {
        IReadOnlyList<string>[] basePaths = [.. resolved.Proxies.Select(EndpointRoute.BasePaths)];
        var (claims, chains) = PathClaims(resolved, basePaths);
        foreach (var (first, last) in chains.Values)
        {
            // Zincir snapshot sırasındadır: iki ucu aynı proxy'deyse bütünü o proxy'nindir ve metin kurulmaz.
            if (claims[first].Proxy == claims[last].Proxy)
            {
                continue;
            }

            var group = SharedGroup(resolved, basePaths, claims, first);
            if (group.Count > 0)
            {
                yield return group;
            }
        }
    }

    // İlk geçiş: her talebin konumu ve yol anahtarının özetinden konum zincirine giden sözlük. Yol metni saklanmaz: taban
    // yolu 2 048 karakter olabilir ve metin (endpoint × taban yolu) sayısıyla çarpılırdı. Zincir, sıralama yapmadan snapshot
    // sırasını korur.
    private static (List<PathClaim> Claims, Dictionary<int, (int First, int Last)> Chains) PathClaims(
        ConfigSnapshot resolved, IReadOnlyList<string>[] basePaths)
    {
        var claims = new List<PathClaim>();
        var chains = new Dictionary<int, (int First, int Last)>();
        for (var i = 0; i < basePaths.Length; i++)
        {
            var endpoints = resolved.Proxies[i].Endpoints;
            for (var j = 0; j < endpoints.Count; j++)
            {
                for (var b = 0; b < basePaths[i].Count; b++)
                {
                    var pathKeys = EndpointRoute.Create(basePaths[i][b], endpoints[j]).PathKeys;
                    for (var k = 0; k < pathKeys.Count; k++)
                    {
                        var index = claims.Count;
                        claims.Add(new PathClaim(i, j, (b * PathKeysPerRoute) + k, EndOfChain));
                        ref var chain = ref CollectionsMarshal.GetValueRefOrAddDefault(
                            chains, pathKeys[k].GetHashCode(), out var exists);
                        if (exists)
                        {
                            claims[chain.Last] = claims[chain.Last] with { Next = index };
                            chain.Last = index;
                        }
                        else
                        {
                            chain = (index, index);
                        }
                    }
                }
            }
        }

        return (claims, chains);
    }

    // İkinci geçiş: zincirin anahtarları yeniden kurulur ve talepler tam anahtara göre ayrılır; bu yüzden özet çakışması
    // sonucu değiştirmez. Çakışmanın getirdiği tek proxy'li anahtarlar atılır.
    private static Dictionary<RoutePathKey, List<(int Proxy, int Endpoint)>> SharedGroup(
        ConfigSnapshot resolved, IReadOnlyList<string>[] basePaths, List<PathClaim> claims, int first)
    {
        var group = new Dictionary<RoutePathKey, List<(int Proxy, int Endpoint)>>();
        for (var index = first; index != EndOfChain; index = claims[index].Next)
        {
            var claim = claims[index];
            var (basePath, key) = Math.DivRem(claim.Route, PathKeysPerRoute);
            var route = EndpointRoute.Create(
                basePaths[claim.Proxy][basePath], resolved.Proxies[claim.Proxy].Endpoints[claim.Endpoint]);
            ref var positions = ref CollectionsMarshal.GetValueRefOrAddDefault(group, route.PathKeys[key], out _);
            (positions ??= []).Add((claim.Proxy, claim.Endpoint));
        }

        foreach (var (pathKey, positions) in group)
        {
            if (positions[0].Proxy == positions[^1].Proxy)
            {
                group.Remove(pathKey);
            }
        }

        return group;
    }

    // Her endpoint'in kazananı; kaybetmeyen endpoint'te null. Host açılımı tek anahtarın sözlüğünde yapılır ve sözlük
    // anahtarla birlikte bırakılır: bellek, yolları paylaşan geniş proxy'lerde host sayısıyla çarpılmaz. Sözlük Clear() ile
    // yeniden kullanılmaz: temizleme bedeli en büyük kapasiteyle orantılıdır ve anahtar sayısıyla çarpılırdı.
    private static (int Proxy, int Endpoint)?[][] Winners(ConfigSnapshot resolved, out int peakOwners)
    {
        var headerSets = new Dictionary<string, int>(StringComparer.Ordinal);
        var criteria = new (int HeaderSet, IReadOnlyList<string?> Hosts)[resolved.Proxies.Count];
        var winners = new (int Proxy, int Endpoint)?[resolved.Proxies.Count][];
        for (var i = 0; i < resolved.Proxies.Count; i++)
        {
            var proxy = resolved.Proxies[i];
            var headerSet = HeaderSet(proxy);
            headerSets.TryAdd(headerSet, headerSets.Count);
            criteria[i] = (headerSets[headerSet], Hosts(proxy));
            winners[i] = new (int Proxy, int Endpoint)?[proxy.Endpoints.Count];
        }

        peakOwners = 0;
        foreach (var positions in SharedGroups(resolved).SelectMany(group => group.Values))
        {
            var owners = new Dictionary<OwnerKey, MethodOwners>();
            foreach (var position in positions)
            {
                var (headerSet, hosts) = criteria[position.Proxy];
                var slots = Slots(resolved.Proxies[position.Proxy].Endpoints[position.Endpoint].Methods);
                foreach (var host in hosts)
                {
                    Claim(ref CollectionsMarshal.GetValueRefOrAddDefault(owners, new OwnerKey(headerSet, host), out _),
                        slots, position, ref winners[position.Proxy][position.Endpoint]);
                }
            }

            peakOwners = Math.Max(peakOwners, owners.Count);
        }

        return winners;
    }

    // Boş yuvaları alır; dolu yuvaların başka proxy'ye ait sahiplerinden snapshot'ta ilk olanı kazanandır. Talepler
    // snapshot sırasıyla geldiği için yuvanın sahibi snapshot'ta ilk olandır: sahip aynı proxy ise önceki proxy'ler o
    // yuvada değildir. Kazanan endpoint'in bütün yuvalarında ve yol anahtarlarında en küçüktür; bu yüzden anahtarların
    // sırası sonucu değiştirmez.
    private static void Claim(ref MethodOwners methods, int slots, (int Proxy, int Endpoint) position,
        ref (int Proxy, int Endpoint)? winner)
    {
        for (; slots != 0; slots &= slots - 1)
        {
            ref var slot = ref methods[BitOperations.TrailingZeroCount(slots)];
            if (slot is not { } owner)
            {
                slot = position;
            }
            else if (owner.Proxy != position.Proxy && (winner is not { } best || owner.CompareTo(best) < 0))
            {
                winner = owner;
            }
        }
    }

    // Yuvaların bit kümesi. Metodun yuvası, doğrulamanın kümesindeki bit sırasıdır; küme dışı metot hiçbir isteği eşlemez ve
    // yok sayılır. Her talepte yeniden hesaplanır; bu yüzden ayırma yapmaz.
    private static int Slots(IReadOnlyList<string> methods)
    {
        var slots = methods.Count == 0 ? 1 << AllMethodsSlot : 0;
        for (var k = 0; k < methods.Count; k++)
        {
            slots |= SnapshotValidator.MethodBit(methods[k]);
        }

        return slots;
    }

    // null "host ölçütsüz" demektir ve yalnız kendisiyle eşittir; boş liste ölçüt değildir.
    private static IReadOnlyList<string?> Hosts(ApiProxy proxy) => proxy.ClientRoute is { Hosts.Count: > 0 } clientRoute
        ? [.. clientRoute.Hosts.Select(host => host.ToLowerInvariant())]
        : [null];

    // Uzunluk öneki ad ve değer sınırlarını korur: başlık değeri herhangi bir ayracı taşıyabilir. Ölçütsüz küme boş metindir.
    private static string HeaderSet(ApiProxy proxy) => string.Concat((proxy.ClientRoute?.Headers ?? [])
        .Select(header => (Name: header.Name.ToLowerInvariant(), header.Value))
        .OrderBy(header => header.Name, StringComparer.Ordinal)
        .Select(header => string.Create(CultureInfo.InvariantCulture,
            $"{header.Name.Length}:{header.Name}{header.Value.Length}:{header.Value}")));

    private static string EndpointPath(int proxy, int endpoint) =>
        SnapshotValidator.Item(SnapshotValidator.Item("$.proxies", proxy) + ".endpoints", endpoint);

    // Bir rotanın bir yol anahtarını taşıması. Route = taban yolu sırası × PathKeysPerRoute + anahtar sırası; Next, özeti
    // aynı olan sonraki talebin sırasıdır.
    private readonly record struct PathClaim(int Proxy, int Endpoint, int Route, int Next);

    // Başlık kümesi numarasıyla taşınır: .NET dize özetini saklamaz ve metin her (talep × host) adımında yeniden özetlenirdi.
    private readonly record struct OwnerKey(int HeaderSet, string? Host);

    // Sekiz metodun ve "tüm metotlar"ın snapshot'ta ilk sahibi.
    [InlineArray(AllMethodsSlot + 1)]
    private struct MethodOwners
    {
        private (int Proxy, int Endpoint)? _element;
    }
}
