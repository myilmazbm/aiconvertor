using System.Text.RegularExpressions;

namespace AiConvertor.Gateway.Routing;

/// <summary>
/// Önceden derlenmiş rota tablosu (FR-1.3: yol sınıfı ve metot alt kümesi). Sınıf sırası exact, en yakın üst yol,
/// en uzun önek ve tanım sırasıyla regex'tir. Aynı anahtardaki adaylarda açık metotlu tanım, metotsuz tanımdan önce
/// gelir; sonra ilk tanımlanan kazanır. Metodu uymayan tanım aday dışıdır ve arama sürer.
/// Tablo değişmezdir ve eşzamanlı okumaya açıktır. <see cref="Match"/> istek yolundadır: regex derlemez, LINQ
/// kullanmaz ve regexsiz eşleşmede bellek ayırmaz.
/// </summary>
internal sealed class RouteTable<T> where T : class
{
    private readonly Dictionary<string, Bucket> _paths;

    // Parent yürüyüşünde üst yol için alt dize ayırmamak içindir.
    private readonly Dictionary<string, Bucket>.AlternateLookup<ReadOnlySpan<char>> _pathsBySpan;

    // En uzun Path anahtarı. Parent yürüyüşü bundan uzun üst yolları denemez; aksi halde "////…" gibi uzun bir
    // yolun her öneki tek tek hash'lenir ve kimliği doğrulanmamış istek karesel CPU harcatır.
    private readonly int _maxPathLength;

    // Uzunluğa göre azalan sırada; ilk eşleşen önek en uzun olandır.
    private readonly Bucket[] _prefixes;

    private readonly Bucket[] _regexes;

    private RouteTable(Dictionary<string, Bucket> paths, int maxPathLength, Bucket[] prefixes, Bucket[] regexes)
    {
        _paths = paths;
        _pathsBySpan = paths.GetAlternateLookup<ReadOnlySpan<char>>();
        _maxPathLength = maxPathLength;
        _prefixes = prefixes;
        _regexes = regexes;
    }

    private interface IBucketVisitor
    {
        /// <summary>Yolu uyan bir anahtarı işler; aramanın bitmesi gerekiyorsa true döner.</summary>
        bool Visit(Bucket bucket);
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

        var paths = new Dictionary<string, BucketBuilder>(StringComparer.Ordinal);
        var prefixes = new Dictionary<string, BucketBuilder>(StringComparer.Ordinal);
        var regexes = new Dictionary<(string BasePath, string Pattern), BucketBuilder>();
        var prefixList = new List<BucketBuilder>();
        var regexList = new List<BucketBuilder>();

        for (var i = 0; i < routes.Count; i++)
        {
            var route = routes[i];
            ArgumentNullException.ThrowIfNull(route, nameof(routes));
            ArgumentNullException.ThrowIfNull(route.Path, nameof(routes));
            ArgumentNullException.ThrowIfNull(route.Methods, nameof(routes));
            if ((route.Kind == RouteKind.Regex) != (route.Pattern is not null))
            {
                throw new ArgumentException("Only regex routes carry a pattern, and every regex route has one.",
                    nameof(routes));
            }

            switch (route.Kind)
            {
                case RouteKind.Path:
                    Add(paths, null, route.Path, route, i);
                    break;
                case RouteKind.Prefix:
                    Add(prefixes, prefixList, route.Path, route, i);
                    break;
                case RouteKind.Regex:
                    // Aynı base path ve aynı desen aynı anahtardır; aralarında metot özgüllüğü geçerlidir.
                    Add(regexes, regexList, (route.Path, route.Pattern!.ToString()), route, i);
                    break;
                default:
                    throw new ArgumentException("Unknown route kind.", nameof(routes));
            }
        }

        // Eşit uzunluktaki iki farklı önek aynı yolu eşleyemez; ikinci ölçüt yalnız sırayı belirli kılar.
        prefixList.Sort(static (a, b) =>
            a.Path.Length != b.Path.Length ? b.Path.Length.CompareTo(a.Path.Length) : a.Order.CompareTo(b.Order));

        var pathBuckets = new Dictionary<string, Bucket>(paths.Count, StringComparer.Ordinal);
        var maxPathLength = 0;
        foreach (var (path, builder) in paths)
        {
            pathBuckets.Add(path, builder.ToBucket());
            maxPathLength = Math.Max(maxPathLength, path.Length);
        }

        return new RouteTable<T>(pathBuckets, maxPathLength, ToBuckets(prefixList), ToBuckets(regexList));
    }

    /// <summary>
    /// <paramref name="path"/> yolunu ve <paramref name="method"/> metodunu tabloda arar. Karşılaştırmalar ordinal ve
    /// büyük/küçük harf duyarlıdır; HEAD, GET tanımıyla örtük eşleşmez. Yol sorgu dizesi içermemelidir.
    /// </summary>
    public RouteMatch<T> Match(string method, string path)
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentNullException.ThrowIfNull(path);

        var selector = new MethodSelector(method);
        Walk(path, ref selector);
        if (selector.Value is not null)
        {
            return RouteMatch<T>.Found(selector.Value);
        }

        if (!selector.PathMatched)
        {
            return RouteMatch<T>.NotFound;
        }

        // Yalnız 405 yolunda: seçici bir şey bulamadıysa yolu uyan her anahtarı ziyaret etmiştir; ikinci yürüyüş
        // aynı anahtarların metotlarını toplar. Hızlı yol böylece Allow için bellek ayırmaz.
        var collector = new AllowCollector(new SortedSet<string>(StringComparer.Ordinal));
        Walk(path, ref collector);
        return RouteMatch<T>.MethodNotAllowed(string.Join(", ", collector.Methods));
    }

    private void Walk<TVisitor>(string path, ref TVisitor visitor) where TVisitor : struct, IBucketVisitor
    {
        if (_paths.Count > 0)
        {
            if (path.Length <= _maxPathLength && _paths.TryGetValue(path, out var bucket) && visitor.Visit(bucket))
            {
                return;
            }

            // Üst yollar '/' sınırında uzundan kısaya: "/a/b/c" ve "/a/b/" için "/a/b", "/a", "/".
            // Arama en uzun anahtarın bir fazlasından başlar: bulunan '/' konumu, yani aday uzunluğu, en çok
            // _maxPathLength olur. Daha uzun adaylar hiçbir anahtarla eşleşemez; atlanmaları sonucu değiştirmez ve
            // maliyeti istemcinin yol uzunluğuna değil tanımlı anahtarlara bağlar.
            var span = path.AsSpan();
            var end = Math.Min(span.Length, _maxPathLength + 1);
            while (true)
            {
                var slash = span[..end].LastIndexOf('/');
                if (slash < 0)
                {
                    break;
                }

                var length = slash == 0 ? 1 : slash;
                if (length >= span.Length)
                {
                    // "/" isteğinin üst yolu yoktur; exact olarak zaten denendi.
                    break;
                }

                if (_pathsBySpan.TryGetValue(span[..length], out bucket) && visitor.Visit(bucket))
                {
                    return;
                }

                if (length == 1)
                {
                    break;
                }

                end = slash;
            }
        }

        foreach (var bucket in _prefixes)
        {
            if (path.StartsWith(bucket.Path, StringComparison.Ordinal) && visitor.Visit(bucket))
            {
                return;
            }
        }

        foreach (var bucket in _regexes)
        {
            if (TryGetRemainderStart(path, bucket.Path, out var start)
                && bucket.Pattern!.IsMatch(path.AsSpan(start))
                && visitor.Visit(bucket))
            {
                return;
            }
        }
    }

    // Regex rotası base path'in segment sınırını aşamaz: "/orders" + ".*" deseni "/ordersx" isteğini eşlemez.
    // Kalan kısım T-M1-06'daki upstream yoluyla aynıdır.
    private static bool TryGetRemainderStart(string path, string basePath, out int start)
    {
        if (basePath is "/")
        {
            start = 0;
            return true;
        }

        start = basePath.Length;
        return path.StartsWith(basePath, StringComparison.Ordinal)
            && (path.Length == basePath.Length || path[basePath.Length] == '/');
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

    private static Bucket[] ToBuckets(List<BucketBuilder> builders)
    {
        var buckets = new Bucket[builders.Count];
        for (var i = 0; i < buckets.Length; i++)
        {
            buckets[i] = builders[i].ToBucket();
        }

        return buckets;
    }

    private readonly struct Candidate(string[] methods, T value)
    {
        public T Value { get; } = value;

        // Boş dizi tüm metotlar demektir.
        public string[] Methods { get; } = methods;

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
    }

    // Aynı anahtarı (yol, önek ya da base path + desen) paylaşan tanımlar; adaylar seçim sırasına dizilidir.
    private sealed class Bucket(string path, Regex? pattern, Candidate[] candidates)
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

        public Bucket ToBucket()
        {
            // Açık metotlu tanımlar önce, metotsuzlar sonra; her grupta tanım sırası korunur.
            var candidates = new Candidate[Routes.Count];
            var next = 0;
            foreach (var route in Routes)
            {
                if (route.Methods.Count > 0)
                {
                    candidates[next++] = new Candidate([.. route.Methods], route.Value);
                }
            }

            foreach (var route in Routes)
            {
                if (route.Methods.Count == 0)
                {
                    candidates[next++] = new Candidate([], route.Value);
                }
            }

            return new Bucket(Path, pattern, candidates);
        }
    }

    private struct MethodSelector(string method) : IBucketVisitor
    {
        public T? Value { get; private set; }

        public bool PathMatched { get; private set; }

        public bool Visit(Bucket bucket)
        {
            foreach (var candidate in bucket.Candidates)
            {
                if (candidate.Allows(method))
                {
                    Value = candidate.Value;
                    return true;
                }
            }

            PathMatched = true;
            return false;
        }
    }

    private readonly struct AllowCollector(SortedSet<string> methods) : IBucketVisitor
    {
        public SortedSet<string> Methods { get; } = methods;

        public bool Visit(Bucket bucket)
        {
            foreach (var candidate in bucket.Candidates)
            {
                foreach (var allowed in candidate.Methods)
                {
                    Methods.Add(allowed);
                }
            }

            return false;
        }
    }
}
