using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text.RegularExpressions;
using AiConvertor.Core.Configuration;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Gateway.Routing;

/// <summary>
/// Önceden derlenmiş rota tablosu (FR-1.3; K-040 (d)–(f)). Sınıf sırası tam yol, en yakın üst yol, en uzun önek ve
/// tanım sırasıyla regex'tir. <see cref="RouteKind.Path"/> tam yolda ve üst yolda, <see cref="RouteKind.Exact"/> yalnız
/// tam yolda adaydır. Yalnız istek yolunu kapsayan taban yollarının regex'leri denenir. Aynı anahtardaki adayların
/// sırası: tam host adı, jokerli host, host ölçütsüz; çok başlık ölçütlü; açık metotlu; ilk tanımlanan. Host'u, başlığı
/// ya da metodu uymayan tanım aday dışıdır ve arama sürer; aday veren ilk anahtarda biter.
/// Tablo değişmezdir ve eşzamanlı okumaya açıktır. Eşleşme istek yolundadır: regex derlemez, LINQ kullanmaz ve
/// regexsiz eşleşmede bellek ayırmaz.
/// </summary>
internal sealed class RouteTable<T> where T : class
{
    // Tam yol anahtarı: Path ve Exact tanımları aynı anahtarda birleşir.
    private readonly PathIndex<Bucket> _fullPaths;

    // Üst yol anahtarı: yalnız Path tanımları. Exact tanımları burada olmadığı için üst yol yürüyüşü onları görmez.
    private readonly PathIndex<Bucket> _parents;

    // Uzunluğa göre azalan sırada; ilk eşleşen önek en uzun olandır.
    private readonly Bucket[] _prefixes;

    // Regex taşıyan her taban yolunun ("/" hariç) aday listesi: kendi desenleri ve onu kapsayan taban yollarınınkiler.
    private readonly PathIndex<Bucket[]> _regexes;

    // "/" taban yolunun desenleri. "/" boş yol ("OPTIONS *") dahil her yolu kapsar; bu yüzden sözlükte aranmaz.
    private readonly Bucket[] _rootRegexes;

    // Host ölçütü olmayan tabloda isteğin host'u ayrıştırılmaz.
    private readonly bool _hasHostCriteria;

    private RouteTable(PathIndex<Bucket> fullPaths, PathIndex<Bucket> parents, Bucket[] prefixes,
        PathIndex<Bucket[]> regexes, Bucket[] rootRegexes, bool hasHostCriteria)
    {
        _fullPaths = fullPaths;
        _parents = parents;
        _prefixes = prefixes;
        _regexes = regexes;
        _rootRegexes = rootRegexes;
        _hasHostCriteria = hasHostCriteria;
    }

    /// <summary>Tanımsız tablo; her istekte <see cref="RouteMatchStatus.NotFound"/> döner.</summary>
    public static RouteTable<T> Empty { get; } = Build([]);

    /// <summary>
    /// Tanımlardan tabloyu kurar. Regex türü dışında <see cref="RouteDefinition{T}.Pattern"/> dolu ya da Regex
    /// türünde boşsa <see cref="ArgumentException"/> fırlatılır.
    /// </summary>
    public static RouteTable<T> Build(IReadOnlyList<RouteDefinition<T>> routes)
    {
        ArgumentNullException.ThrowIfNull(routes);

        var fullPaths = new Dictionary<string, BucketBuilder>(StringComparer.Ordinal);
        var parents = new Dictionary<string, BucketBuilder>(StringComparer.Ordinal);
        var prefixes = new Dictionary<string, BucketBuilder>(StringComparer.Ordinal);
        var regexes = new Dictionary<(string BasePath, string Pattern), BucketBuilder>();
        var prefixList = new List<BucketBuilder>();
        var regexList = new List<BucketBuilder>();
        var hasHostCriteria = false;

        for (var i = 0; i < routes.Count; i++)
        {
            var route = routes[i];
            ArgumentNullException.ThrowIfNull(route, nameof(routes));
            ArgumentNullException.ThrowIfNull(route.Path, nameof(routes));
            ArgumentNullException.ThrowIfNull(route.Methods, nameof(routes));
            ArgumentNullException.ThrowIfNull(route.Hosts, nameof(routes));
            ArgumentNullException.ThrowIfNull(route.Headers, nameof(routes));
            hasHostCriteria |= route.Hosts.Count > 0;
            if ((route.Kind == RouteKind.Regex) != (route.Pattern is not null))
            {
                throw new ArgumentException("Only regex routes carry a pattern, and every regex route has one.",
                    nameof(routes));
            }

            switch (route.Kind)
            {
                case RouteKind.Path:
                    Add(fullPaths, null, route.Path, route, i);
                    Add(parents, null, route.Path, route, i);
                    break;
                case RouteKind.Exact:
                    Add(fullPaths, null, route.Path, route, i);
                    break;
                case RouteKind.Prefix:
                    Add(prefixes, prefixList, route.Path, route, i);
                    break;
                case RouteKind.Regex:
                    // Aynı base path ve aynı desen aynı anahtardır; aralarında host, başlık ve metot özgüllüğü geçerlidir.
                    Add(regexes, regexList, (route.Path, route.Pattern!.ToString()), route, i);
                    break;
                default:
                    throw new ArgumentException("Unknown route kind.", nameof(routes));
            }
        }

        // Eşit uzunluktaki iki farklı önek aynı yolu eşleyemez; ikinci ölçüt yalnız sırayı belirli kılar.
        prefixList.Sort(static (a, b) =>
            a.Path.Length != b.Path.Length ? b.Path.Length.CompareTo(a.Path.Length) : a.Order.CompareTo(b.Order));

        var regexBuckets = ToBuckets(regexList);
        return new RouteTable<T>(ToIndex(fullPaths), ToIndex(parents), ToBuckets(prefixList),
            GroupByBasePath(regexBuckets), [.. regexBuckets.Where(b => b.Path is "/")], hasHostCriteria);
    }

    /// <summary>
    /// Host'suz ve başlıksız isteği arar: host ya da başlık ölçütü olan tanımlar aday değildir. Öteki kurallar
    /// <see cref="Match(string, string, string?, IHeaderDictionary?)"/> ile aynıdır.
    /// </summary>
    public RouteMatch<T> Match(string method, string path) => Match(method, path, host: null, headers: null);

    /// <summary>
    /// İsteği tabloda arar. Yol, metot ve başlık değeri karşılaştırmaları ordinal ve büyük/küçük harf duyarlıdır; HEAD,
    /// GET tanımıyla örtük eşleşmez. Yol sorgu dizesi içermemelidir. Yalnız metodu uymayan tanım varsa sonuç 405'tir ve
    /// <c>Allow</c> yalnız yolu, host'u ve başlıkları uyan tanımların metotlarını taşır.
    /// </summary>
    /// <param name="method">İsteğin metodu.</param>
    /// <param name="path">İsteğin çözülmüş yolu.</param>
    /// <param name="host">
    /// İsteğin host'u, portlu ya da portsuz. Null, boş ya da ayrıştırılamayan değer hiçbir host ölçütüne uymaz.
    /// </param>
    /// <param name="headers">İsteğin başlıkları; null ise hiçbir başlık ölçütü uymaz.</param>
    public RouteMatch<T> Match(string method, string path, string? host, IHeaderDictionary? headers)
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentNullException.ThrowIfNull(path);

        var search = new Search(method, _hasHostCriteria ? RequestHost.Parse(host) : default, headers);
        Walk(path, ref search);
        if (search.Value is { } value)
        {
            return RouteMatch<T>.Found(value);
        }

        if (!search.MethodMismatch)
        {
            return RouteMatch<T>.NotFound;
        }

        // Yalnız metodu uymayan bir anahtar görüldüyse: ikinci yürüyüş Allow'u toplar ve ilk yürüyüşte denenmeyen
        // desenleri dener. Hızlı yol böylece ne Allow için bellek ayırır ne de seçemeyeceği tanımın desenini çalıştırır.
        var allow = new SortedSet<string>(StringComparer.Ordinal);
        search.Allow = allow;
        Walk(path, ref search);
        return allow.Count == 0
            ? RouteMatch<T>.NotFound
            : RouteMatch<T>.MethodNotAllowed(string.Join(", ", allow));
    }

    /// <summary>
    /// <paramref name="path"/> için denenecek regex anahtarları, tanım sırasıyla: isteği segment sınırında kapsayan en
    /// uzun taban yolunun listesi. "/orders" taban yolu "/ordersx" isteğini kapsamaz. Kapsayan taban yolu yoksa sonuç
    /// boştur.
    /// </summary>
    internal ReadOnlySpan<Bucket> RegexCandidates(ReadOnlySpan<char> path)
    {
        if (_regexes.TryGetValue(path, out var buckets))
        {
            return buckets;
        }

        var end = path.Length;
        while (TryNextParent(path, _regexes.MaxLength, ref end, out var length))
        {
            if (_regexes.TryGetValue(path[..length], out buckets))
            {
                return buckets;
            }
        }

        return _rootRegexes;
    }

    /// <summary>
    /// <paramref name="path"/>'in '/' sınırındaki (segment sınırı) bir sonraki üst yolunu verir; adaylar uzundan kısaya
    /// gelir: "/a/b/c" ve "/a/b/" için "/a/b", "/a", "/". Yolun kendisi aday değildir.
    /// </summary>
    /// <param name="path">İstek yolu.</param>
    /// <param name="maxLength">
    /// Aranan en uzun anahtarın uzunluğu; daha uzun aday verilmez. Aksi halde "////…" gibi uzun bir yolun her öneki tek
    /// tek hash'lenir ve kimliği doğrulanmamış istek karesel CPU harcatır. Daha uzun adaylar hiçbir anahtarla
    /// eşleşemez; atlanmaları sonucu değiştirmez ve maliyeti istemcinin yol uzunluğuna değil tanımlı anahtarlara bağlar.
    /// </param>
    /// <param name="end">Yürüyüşün durumu; ilk çağrıda yolun uzunluğudur ve çağıran onu değiştirmez.</param>
    /// <param name="length">Adayın uzunluğu: aday, yolun ilk <paramref name="length"/> karakteridir.</param>
    internal static bool TryNextParent(ReadOnlySpan<char> path, int maxLength, ref int end, out int length)
    {
        // Arama maxLength'in bir fazlasından başlar: bulunan '/' konumu, yani aday uzunluğu, en çok maxLength olur.
        if (end > maxLength)
        {
            end = maxLength + 1;
        }

        // Baştaki '/' için aday kökün kendisidir ("/"); ondan kısa aday yoktur. "/" isteğinin üst yolu da yoktur.
        var slash = path[..end].LastIndexOf('/');
        length = Math.Max(slash, 1);
        if (slash < 0 || length > maxLength || length >= path.Length)
        {
            end = 0;
            length = 0;
            return false;
        }

        end = length == 1 ? 0 : slash;
        return true;
    }

    private void Walk(string path, ref Search search)
    {
        if (_fullPaths.TryGetValue(path, out var bucket) && search.Visit(bucket, default))
        {
            return;
        }

        var span = path.AsSpan();
        var end = span.Length;
        while (TryNextParent(span, _parents.MaxLength, ref end, out var length))
        {
            if (_parents.TryGetValue(span[..length], out bucket) && search.Visit(bucket, default))
            {
                return;
            }
        }

        foreach (var prefix in _prefixes)
        {
            if (path.StartsWith(prefix.Path, StringComparison.Ordinal) && search.Visit(prefix, default))
            {
                return;
            }
        }

        foreach (var regex in RegexCandidates(span))
        {
            // Aday listesi segment sınırını garanti eder; kalan kısım T-M1-06'daki upstream yoluyla aynıdır.
            var start = regex.Path is "/" ? 0 : regex.Path.Length;
            if (search.Visit(regex, span[start..]))
            {
                return;
            }
        }
    }

    // İç içe taban yollarında üst yolun desenleri alt listeye tanım sırasıyla katılır. Böylece istek yalnız en uzun
    // kapsayan taban yolunun listesini dener: daha kısa kapsayanlar o taban yolunun da üst yollarıdır.
    private static PathIndex<Bucket[]> GroupByBasePath(Bucket[] regexes)
    {
        var positions = new Dictionary<string, List<int>>(StringComparer.Ordinal);
        for (var i = 0; i < regexes.Length; i++)
        {
            if (!positions.TryGetValue(regexes[i].Path, out var own))
            {
                positions.Add(regexes[i].Path, own = []);
            }

            own.Add(i);
        }

        positions.Remove("/", out var root);
        var positionsBySpan = positions.GetAlternateLookup<ReadOnlySpan<char>>();
        var lists = new Dictionary<string, Bucket[]>(positions.Count, StringComparer.Ordinal);
        foreach (var (basePath, own) in positions)
        {
            List<int> covering = [.. root ?? [], .. own];
            var end = basePath.Length;
            while (TryNextParent(basePath, basePath.Length, ref end, out var length))
            {
                if (positionsBySpan.TryGetValue(basePath.AsSpan(0, length), out var outer))
                {
                    covering.AddRange(outer);
                }
            }

            covering.Sort();
            lists.Add(basePath, [.. covering.Select(i => regexes[i])]);
        }

        return new PathIndex<Bucket[]>(lists);
    }

    private static void Add<TKey>(
        Dictionary<TKey, BucketBuilder> map,
        List<BucketBuilder>? ordered,
        TKey key,
        RouteDefinition<T> route,
        int order) where TKey : notnull
    {
        if (!map.TryGetValue(key, out var builder))
        {
            builder = new BucketBuilder(route.Path, route.Pattern, order);
            map.Add(key, builder);
            ordered?.Add(builder);
        }

        builder.Routes.Add(route);
    }

    private static PathIndex<Bucket> ToIndex(Dictionary<string, BucketBuilder> builders) =>
        new(builders.ToDictionary(b => b.Key, b => b.Value.ToBucket(), StringComparer.Ordinal));

    private static Bucket[] ToBuckets(List<BucketBuilder> builders)
    {
        var buckets = new Bucket[builders.Count];
        for (var i = 0; i < buckets.Length; i++)
        {
            buckets[i] = builders[i].ToBucket();
        }

        return buckets;
    }

    // Yol → değer sözlüğü. En uzun anahtardan uzun yol özetlenmez; arama alt dize ayırmaz.
    private sealed class PathIndex<TValue> where TValue : class
    {
        private readonly Dictionary<string, TValue>.AlternateLookup<ReadOnlySpan<char>> _lookup;

        public PathIndex(Dictionary<string, TValue> values)
        {
            _lookup = values.GetAlternateLookup<ReadOnlySpan<char>>();
            MaxLength = values.Keys.Select(k => k.Length).DefaultIfEmpty().Max();
        }

        /// <summary>En uzun anahtarın uzunluğu; sözlük boşsa 0.</summary>
        public int MaxLength { get; }

        public bool TryGetValue(ReadOnlySpan<char> path, [NotNullWhen(true)] out TValue? value)
        {
            if (path.Length <= MaxLength)
            {
                return _lookup.TryGetValue(path, out value);
            }

            value = null;
            return false;
        }
    }

    internal readonly struct Candidate(string[] hosts, RouteHeaderMatch[] headers, string[] methods, T value)
    {
        public T Value { get; } = value;

        // Boş dizi tüm metotlar demektir.
        public string[] Methods { get; } = methods;

        public bool MatchesCriteria(RequestHost host, IHeaderDictionary? requestHeaders) =>
            (hosts.Length == 0 || MatchesHost(host)) && (headers.Length == 0 || MatchesHeaders(requestHeaders));

        public bool Allows(string method)
        {
            if (Methods.Length == 0)
            {
                return true;
            }

            foreach (var allowed in Methods)
            {
                if (string.Equals(allowed, method, StringComparison.Ordinal))
                {
                    return true;
                }
            }

            return false;
        }

        private bool MatchesHost(RequestHost host)
        {
            foreach (var criterion in hosts)
            {
                if (host.Matches(criterion))
                {
                    return true;
                }
            }

            return false;
        }

        // Yinelenen başlık uymaz: backend'in hangi değeri okuyacağı belli değildir.
        private bool MatchesHeaders(IHeaderDictionary? requestHeaders)
        {
            if (requestHeaders is null)
            {
                return false;
            }

            foreach (var criterion in headers)
            {
                if (!requestHeaders.TryGetValue(criterion.Name, out var values)
                    || values.Count != 1
                    || !string.Equals(values[0], criterion.Value, StringComparison.Ordinal))
                {
                    return false;
                }
            }

            return true;
        }
    }

    // Aynı anahtarı (yol, önek ya da base path + desen) paylaşan tanımlar; adaylar seçim sırasına dizilidir.
    internal sealed class Bucket(string path, Regex? pattern, Candidate[] candidates)
    {
        public string Path { get; } = path;

        public Regex? Pattern { get; } = pattern;

        public Candidate[] Candidates { get; } = candidates;
    }

    private sealed class BucketBuilder(string path, Regex? pattern, int order)
    {
        public string Path { get; } = path;

        public int Order { get; } = order;

        public List<RouteDefinition<T>> Routes { get; } = [];

        // OrderBy kararlıdır: eşit özgüllükte tanım sırası (proxy, endpoint, taban yolu) korunur.
        public Bucket ToBucket() => new(Path, pattern,
        [
            .. Routes.SelectMany(SplitByHostRank)
                .OrderBy(c => c.HostRank)
                .ThenByDescending(c => c.Route.Headers.Count)
                .ThenBy(c => c.Route.Methods.Count == 0)
                .Select(c => new Candidate(c.Hosts, [.. c.Route.Headers], [.. c.Route.Methods], c.Route.Value)),
        ]);

        // Tam ad ve joker ayrı özgüllüktedir; ikisini birlikte taşıyan tanım iki adaya bölünür.
        private static IEnumerable<(int HostRank, string[] Hosts, RouteDefinition<T> Route)> SplitByHostRank(
            RouteDefinition<T> route)
        {
            if (route.Hosts.Count == 0)
            {
                yield return (2, [], route);
                yield break;
            }

            foreach (var group in route.Hosts.GroupBy(RequestHost.IsWildcard))
            {
                yield return (group.Key ? 1 : 0, [.. group], route);
            }
        }
    }

    // Bir aramanın durumu. İlk yürüyüş adayı, Allow verilmiş ikinci yürüyüş uyan tanımların metotlarını bulur.
    private ref struct Search(string method, RequestHost host, IHeaderDictionary? headers)
    {
        private readonly RequestHost _host = host;

        public T? Value { get; private set; }

        // Host'u ve başlıkları uyan, ama metodu uymayan bir anahtar görüldü. Regex anahtarının deseni henüz denenmemiştir.
        public bool MethodMismatch { get; private set; }

        public SortedSet<string>? Allow { get; set; }

        /// <summary>
        /// Yolu uyan bir anahtarı işler; aramanın bitmesi gerekiyorsa true döner. Regex anahtarının deseni burada, host,
        /// başlık ve metottan sonra <paramref name="rest"/> üzerinde denenir.
        /// </summary>
        public bool Visit(Bucket bucket, ReadOnlySpan<char> rest)
        {
            var mismatch = false;
            foreach (var candidate in bucket.Candidates)
            {
                if (!candidate.MatchesCriteria(_host, headers))
                {
                    continue;
                }

                if (candidate.Allows(method))
                {
                    // İkinci yürüyüşte buraya yalnız deseni ilk yürüyüşte uymamış anahtar gelir.
                    if (Allow is not null || bucket.Pattern?.IsMatch(rest) == false)
                    {
                        return false;
                    }

                    Value = candidate.Value;
                    return true;
                }

                mismatch = true;
            }

            if (!mismatch)
            {
                return false;
            }

            MethodMismatch = true;
            if (Allow is not null && bucket.Pattern?.IsMatch(rest) != false)
            {
                CollectMethods(bucket, Allow);
            }

            return false;
        }

        private readonly void CollectMethods(Bucket bucket, SortedSet<string> allow)
        {
            foreach (var candidate in bucket.Candidates)
            {
                if (candidate.MatchesCriteria(_host, headers))
                {
                    allow.UnionWith(candidate.Methods);
                }
            }
        }
    }
}

/// <summary>
/// İsteğin host'u: portu atılmış ad. Ayrıştırma ve karşılaştırma span üzerindedir, bellek ayırmaz. Portu geçersiz ya da
/// adında DNS adı ve IPv4 karakterleri dışında karakter olan değer hiçbir ölçüte uymaz (fail-closed). Uzunluk ve etiket
/// biçimi denetlenmez: ölçütün kendisi doğrulanmıştır. <c>default</c> host'suz istektir.
/// </summary>
internal readonly ref struct RequestHost
{
    private static readonly SearchValues<char> NameChars =
        SearchValues.Create("-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");

    private static readonly SearchValues<char> IPv4Chars = SearchValues.Create(".0123456789");

    private readonly ReadOnlySpan<char> _name;

    // Yalnız rakam ve noktadan oluşan ad da adres sayılır; yapılandırma onu DNS adı kabul etmez.
    private readonly bool _isAddress;

    private RequestHost(ReadOnlySpan<char> name, bool isAddress)
    {
        _name = name;
        _isAddress = isAddress;
    }

    public static RequestHost Parse(string? value)
    {
        var text = value.AsSpan();
        if (text.StartsWith('['))
        {
            // Köşeli parantez içindeki ':' adresin parçasıdır; IPv6 metin olarak karşılaştırılır.
            var end = text.IndexOf(']') + 1;
            return end > 0 && IsPortOrEmpty(text[end..]) ? new RequestHost(text[..end], isAddress: true) : default;
        }

        var colon = text.IndexOf(':');
        var name = colon < 0 ? text : text[..colon];
        return name.ContainsAnyExcept(NameChars) || (colon >= 0 && !IsPortOrEmpty(text[colon..]))
            ? default
            : new RequestHost(name, isAddress: !name.ContainsAnyExcept(IPv4Chars));
    }

    /// <summary>Ölçüt jokerli mi: <c>*</c> bütün ilk ya da son etiketin yerindedir.</summary>
    public static bool IsWildcard(string criterion) => criterion.Contains('*', StringComparison.Ordinal);

    /// <summary>
    /// Host ölçüte uyar mı. Tam ad ordinal ve harf duyarsız karşılaştırılır. Joker boş olmayan tek bir etiketin yerine
    /// geçer ve IP adresine uymaz.
    /// </summary>
    public bool Matches(string criterion)
    {
        if (_name.IsEmpty)
        {
            return false;
        }

        if (!IsWildcard(criterion))
        {
            return _name.Equals(criterion, StringComparison.OrdinalIgnoreCase);
        }

        // Sabit kısım noktasını da taşır: "*.example.com" için ".example.com", "api.*" için "api.".
        var first = criterion[0] == '*';
        var labels = first ? criterion.AsSpan(1) : criterion.AsSpan(0, criterion.Length - 1);
        if (_isAddress
            || !(first
                ? _name.EndsWith(labels, StringComparison.OrdinalIgnoreCase)
                : _name.StartsWith(labels, StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        var label = first ? _name[..^labels.Length] : _name[labels.Length..];
        return !label.IsEmpty && !label.Contains('.');
    }

    // Boş kalan ya da ":" ve ardından port numarası.
    private static bool IsPortOrEmpty(ReadOnlySpan<char> rest) =>
        rest.IsEmpty
        || (rest[0] == ':' && ushort.TryParse(rest[1..], NumberStyles.None, CultureInfo.InvariantCulture, out _));
}
