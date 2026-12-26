namespace AiConvertor.Core.Configuration;

/// <summary>Endpoint'in yol sınıfı (FR-1.3).</summary>
public enum EndpointRouteKind
{
    /// <summary>Tam yol: hem kendi yolunu hem alt yollarını yakalar.</summary>
    Path,

    /// <summary>Sondaki '*' atılmış, karakter bazlı önek.</summary>
    Prefix,

    /// <summary>Taban yolundan sonraki kalan kısma uygulanan çıpalı desen.</summary>
    Regex,

    /// <summary>Yalnız yolun kendisi; alt yolları yakalamaz (K-040 (b)).</summary>
    Exact,
}

/// <summary>Yol anahtarının türü (K-040 (e), (h) 1).</summary>
public enum RoutePathKeyKind
{
    /// <summary>Yolun kendisi.</summary>
    FullPath,

    /// <summary>Alt yolları yakalayan üst yol.</summary>
    Parent,

    /// <summary>Karakter bazlı önek.</summary>
    Prefix,

    /// <summary>Taban yolu ve sarmalanmış desen metni.</summary>
    Regex,
}

/// <summary>
/// Rotaların aynı istek yolunu paylaşıp paylaşmadığını belirleyen anahtar (K-040 (e), (h) 1). Eşitlik ordinaldir ve türü
/// kapsar: aynı metinli tam yol, üst yol ve önek farklı anahtarlardır.
/// </summary>
/// <param name="Kind">Anahtarın türü.</param>
/// <param name="Path">Tam yol, üst yol ya da önek; <see cref="RoutePathKeyKind.Regex"/> türünde taban yolu.</param>
/// <param name="Pattern">Sarmalanmış desen metni; yalnız <see cref="RoutePathKeyKind.Regex"/> türünde doludur.</param>
public readonly record struct RoutePathKey(RoutePathKeyKind Kind, string Path, string? Pattern);

/// <summary>
/// Bir endpoint'in bir taban yolu altındaki rotası: tam yol, sınıf, sarmalanmış desen metni ve yol anahtarları. Bu
/// kuralların tek yeridir (K-040 (a)); Gateway ve doğrulayıcı yalnız onu kullanır. Saf tiptir: regex derlemez ve G/Ç
/// yapmaz; <see cref="Create"/> girdiyi doğrulamaz.
/// </summary>
public sealed class EndpointRoute
{
    private EndpointRoute(EndpointRouteKind kind, string basePath, string path, string? pattern,
        IReadOnlyList<RoutePathKey> pathKeys)
    {
        Kind = kind;
        BasePath = basePath;
        Path = path;
        Pattern = pattern;
        PathKeys = pathKeys;
    }

    /// <summary>Yol sınıfı.</summary>
    public EndpointRouteKind Kind { get; }

    /// <summary>Rotanın taban yolu.</summary>
    public string BasePath { get; }

    /// <summary>
    /// Tam yol. <see cref="EndpointRouteKind.Prefix"/> sınıfında sondaki '*' atılmıştır;
    /// <see cref="EndpointRouteKind.Regex"/> sınıfında taban yoludur.
    /// </summary>
    public string Path { get; }

    /// <summary>
    /// Taban yolundan sonraki kalan kısma uygulanan <c>^(?:desen)$</c> metni; yalnız
    /// <see cref="EndpointRouteKind.Regex"/> sınıfında doludur.
    /// </summary>
    public string? Pattern { get; }

    /// <summary>
    /// Yol anahtarları: <see cref="EndpointRouteKind.Path"/> sınıfında <see cref="RoutePathKeyKind.FullPath"/> ve
    /// <see cref="RoutePathKeyKind.Parent"/>, öteki sınıflarda tek anahtar. <see cref="EndpointRouteKind.Exact"/> sınıfının
    /// anahtarı <see cref="RoutePathKeyKind.FullPath"/>'tir.
    /// </summary>
    public IReadOnlyList<RoutePathKey> PathKeys { get; }

    /// <summary>
    /// Proxy'nin taban yolları, seçim sırasıyla (K-040 (e) 5): önce <c>base_path</c>, sonra <c>client_route.paths</c>. Her
    /// endpoint her taban yolu için ayrı rotadır.
    /// </summary>
    public static IReadOnlyList<string> BasePaths(ApiProxy proxy)
    {
        ArgumentNullException.ThrowIfNull(proxy);
        return proxy.ClientRoute is { } clientRoute ? [proxy.BasePath, .. clientRoute.Paths] : [proxy.BasePath];
    }

    /// <summary>
    /// <paramref name="path"/>, <c>match: exact</c> endpoint'inin yolu olabilirse true: <c>match: path</c> yol
    /// kuralları geçerlidir ve '*' yoktur. Ayrılmış önek (<see cref="ReservedPaths"/>) taban yoluna bağlıdır; burada
    /// denetlenmez.
    /// </summary>
    public static bool IsValidExactPath(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        return SnapshotValidator.IsPathLike(path) && !path.AsSpan().Contains('*');
    }

    /// <summary>
    /// <paramref name="endpoint"/>'in <paramref name="basePath"/> altındaki rotasını verir. '*' ile biten path endpoint'i
    /// önek, öteki path endpoint'leri tam yol olur. Exact endpoint'inin birleşimi düzdür: <c>/orders</c> + <c>/</c> =
    /// <c>/orders/</c>.
    /// </summary>
    public static EndpointRoute Create(string basePath, ApiEndpoint endpoint)
    {
        ArgumentNullException.ThrowIfNull(basePath);
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentNullException.ThrowIfNull(endpoint.Path);

        if (endpoint.Match == PathMatchType.Regex)
        {
            var pattern = Anchor(endpoint.Path);
            return new EndpointRoute(EndpointRouteKind.Regex, basePath, basePath, pattern,
                [new RoutePathKey(RoutePathKeyKind.Regex, basePath, pattern)]);
        }

        if (endpoint.Match == PathMatchType.Exact)
        {
            var exactPath = Concat(basePath, endpoint.Path);
            return new EndpointRoute(EndpointRouteKind.Exact, basePath, exactPath, null,
                [new RoutePathKey(RoutePathKeyKind.FullPath, exactPath, null)]);
        }

        var path = endpoint.Path is "/" ? basePath : Concat(basePath, endpoint.Path);
        if (path.EndsWith('*'))
        {
            var prefix = path[..^1];
            return new EndpointRoute(EndpointRouteKind.Prefix, basePath, prefix, null,
                [new RoutePathKey(RoutePathKeyKind.Prefix, prefix, null)]);
        }

        return new EndpointRoute(EndpointRouteKind.Path, basePath, path, null,
        [
            new RoutePathKey(RoutePathKeyKind.FullPath, path, null),
            new RoutePathKey(RoutePathKeyKind.Parent, path, null),
        ]);
    }

    /// <summary>
    /// Deseni kalan yolun tamamına çıpalar. Grup, "a|b" gibi seçenekli desenin her kolunun iki uca da bağlanmasını sağlar.
    /// Doğrulayıcı taban yolu olmadan yalnız bu metni denetler.
    /// </summary>
    internal static string Anchor(string pattern) => "^(?:" + pattern + ")$";

    // "/" taban yolu birleşimde çift '/' üretmez.
    private static string Concat(string basePath, string endpointPath) =>
        basePath is "/" ? endpointPath : basePath + endpointPath;
}
