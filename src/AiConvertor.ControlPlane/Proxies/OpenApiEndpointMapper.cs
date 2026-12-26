using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using System.Text.RegularExpressions;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.Core.Configuration;
using Microsoft.OpenApi;

namespace AiConvertor.ControlPlane.Proxies;

/// <summary>
/// Ayrıştırılmış API tanımını proxy taslağının parçalarına eşler (T-M4-10 "Eşleme"; docs/yonetim-api.md
/// "İçe aktarma"): sunucu URL'si, <c>base_path</c>, hedef, ad ve endpoint'ler. Şablonsuz yol <c>match: exact</c>,
/// şablonlu yol <c>match: regex</c> olur (K-040 (j)). Her endpoint yalnız kendi yoluyla eşleşir; belgede olmayan alt
/// yollar iletilmez.
/// </summary>
internal static class OpenApiEndpointMapper
{
    /// <summary>Bir içe aktarmada en çok endpoint (operasyonu olan yol) sayısı.</summary>
    internal const int MaxEndpoints = 1000;

    /// <summary>Başlıktan türetilen adın en büyük uzunluğu (UTF-16 kod birimi).</summary>
    internal const int MaxNameLength = 200;

    /// <summary>Yol şablonundaki her <c>{ad}</c> ifadesinin yerine yazılan desen: tek bir yol parçası.</summary>
    internal const string ParameterPattern = "[^/]+";

    internal const string PathsPath = "$.paths";
    internal const string NoOperationsMessage = "The API description has no operations.";
    internal const string TooManyEndpointsMessage = "The API description must have at most 1000 paths with operations.";

    /// <summary>Ürünün sekiz metodunun sabit sırası: içe aktarılan endpoint'te ve üretilen belgede (<see cref="OpenApiExporter"/>).</summary>
    internal static readonly HttpMethod[] MethodOrder =
    [
        HttpMethod.Get, HttpMethod.Put, HttpMethod.Post, HttpMethod.Delete,
        HttpMethod.Options, HttpMethod.Head, HttpMethod.Patch, HttpMethod.Trace,
    ];

    // Belgeye gömülü "${SECRET}" ortamda çözülüp DNS sorgusuyla sızmasın (MR-12, MR-15); '{' ve '}' çözülmemiş sunucu
    // değişkenidir.
    private static readonly SearchValues<char> ForbiddenTargetChars = SearchValues.Create("${}");

    /// <summary>
    /// Hedef ve <c>base_path</c>'in türetildiği sunucu URL'si; yoksa null. OAS3'te <c>servers[0]</c>, değişkenleri
    /// varsayılanlarıyla yerine konmuş olarak. Swagger 2'de kütüphanenin <c>host</c>, <c>basePath</c> ve
    /// <c>schemes</c>'ten ürettiği sunucular arasında <c>https</c> olan, yoksa ilki.
    /// </summary>
    public static string? SelectServerUrl(OpenApiDocument document, OpenApiSpecVersion version)
    {
        ArgumentNullException.ThrowIfNull(document);
        var servers = document.Servers;
        if (servers is null || servers.Count == 0)
        {
            return null;
        }

        if (version != OpenApiSpecVersion.OpenApi2_0)
        {
            return SubstituteVariables(servers[0]);
        }

        foreach (var server in servers)
        {
            if (server.Url is { } url && url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                return url;
            }
        }

        return servers[0].Url;
    }

    /// <summary>
    /// Sunucu URL'sindeki her <c>{ad}</c>'ı değişkenin varsayılan değeriyle değiştirir. Tanımsız ya da varsayılansız bir
    /// değişken veya kapanmamış <c>{</c> varsa URL yok sayılır (null).
    /// </summary>
    public static string? SubstituteVariables(OpenApiServer server)
    {
        ArgumentNullException.ThrowIfNull(server);
        var url = server.Url;
        if (url is null)
        {
            return null;
        }

        var open = url.IndexOf('{', StringComparison.Ordinal);
        if (open < 0)
        {
            return url;
        }

        var builder = new StringBuilder(url.Length);
        var start = 0;
        while (open >= 0)
        {
            var close = url.IndexOf('}', open + 1);
            if (close < 0
                || server.Variables is null
                || !server.Variables.TryGetValue(url[(open + 1)..close], out var variable)
                || variable?.Default is not { } value)
            {
                return null;
            }

            builder.Append(url, start, open - start).Append(value);
            start = close + 1;
            open = url.IndexOf('{', start);
        }

        return builder.Append(url, start, url.Length - start).ToString();
    }

    /// <summary>
    /// Sunucu URL'sinin yol kısmı: mutlak URL'de yolu, ağ yolu başvurusunda (<c>//host/yol</c>, ör. şemasız Swagger 2)
    /// authority'den sonraki kısım, diğer göreli URL'lerde kendisi; sorgu ve fragment atılır. Sondaki <c>/</c>'ler
    /// kırpılır; sonuç boşsa ya da sunucu yoksa <c>/</c>.
    /// </summary>
    public static string DeriveBasePath(string? serverUrl)
    {
        string path;
        if (serverUrl is null)
        {
            path = "";
        }
        else if (Uri.TryCreate(serverUrl, UriKind.Absolute, out var uri) && !uri.IsFile)
        {
            // file şeması dışarıda kalır: Unix'te "/v1", Windows'ta "//host/v1" mutlak file URI'si sayılır.
            path = uri.AbsolutePath;
        }
        else
        {
            path = serverUrl[..EndOfPath(serverUrl)];
            if (path.StartsWith("//", StringComparison.Ordinal))
            {
                var slash = path.IndexOf('/', 2);
                path = slash < 0 ? "" : path[slash..];
            }
        }

        path = path.TrimEnd('/');
        return path.Length == 0 ? "/" : path;
    }

    /// <summary>
    /// Sunucu URL'si mutlak http/https ise origin'i ve yolu (<c>şema://host[:port][/yol]</c>); userinfo, sorgu, fragment
    /// ve sondaki <c>/</c>'ler atılır. URL ya da hedef <c>$</c>, <c>{</c> veya <c>}</c> içeriyorsa hedef türetilmez
    /// (null).
    /// </summary>
    public static string? DeriveTarget(string? serverUrl)
    {
        if (serverUrl is null
            || serverUrl.AsSpan().ContainsAny(ForbiddenTargetChars)
            || !TryParseHttpUrl(serverUrl, out var uri))
        {
            return null;
        }

        var target = uri.GetComponents(UriComponents.SchemeAndServer | UriComponents.Path, UriFormat.UriEscaped)
            .TrimEnd('/');
        return target.AsSpan().ContainsAny(ForbiddenTargetChars) ? null : target;
    }

    /// <summary>
    /// Başlıktan proxy adı: kırpılır ve <see cref="MaxNameLength"/> karaktere kesilir. Kesme bir vekil çiftini bölmez;
    /// sonuç boşsa <paramref name="proxyId"/>.
    /// </summary>
    public static string DeriveName(string? title, string proxyId)
    {
        ArgumentNullException.ThrowIfNull(proxyId);
        var name = title?.Trim() ?? "";
        if (name.Length > MaxNameLength)
        {
            name = name[..(char.IsHighSurrogate(name[MaxNameLength - 1]) ? MaxNameLength - 1 : MaxNameLength)];
        }

        return name.Length == 0 ? proxyId : name;
    }

    /// <summary>
    /// Yol şablonunun tam eşleşme deseni. Düz parçalar <see cref="Regex.Escape"/> edilir, her <c>{ad}</c> ifadesi
    /// <see cref="ParameterPattern"/> olur (ör. <c>/files/{n}.json</c> → <c>/files/[^/]+\.json</c>). Kapanmamış
    /// <c>{</c> düz metindir. <paramref name="templated"/> şablonda en az bir ifade olduğunu söyler. İçe aktarma ile OpenAPI
    /// üretiminin ortak kuralıdır: <see cref="OpenApiExporter"/> bir deseni ancak bu metot aynı metni verirse şablona çevirir.
    /// </summary>
    public static string ToRegex(string template, out bool templated)
    {
        ArgumentNullException.ThrowIfNull(template);
        templated = false;
        var builder = new StringBuilder(template.Length + 8);
        var start = 0;
        while (true)
        {
            var open = template.IndexOf('{', start);
            var close = open < 0 ? -1 : template.IndexOf('}', open + 1);
            if (close < 0)
            {
                break;
            }

            builder.Append(Regex.Escape(template[start..open])).Append(ParameterPattern);
            templated = true;
            start = close + 1;
        }

        return builder.Append(Regex.Escape(template[start..])).ToString();
    }

    /// <summary>
    /// Yol öğelerinden endpoint'leri üretir. Metotlar GET, PUT, POST, DELETE, OPTIONS, HEAD, PATCH, TRACE sırasıyla,
    /// operasyonu olanlardır; operasyonsuz yollar atlanır. Önce şablonsuz, sonra şablonlu yollar gelir; her grup belge
    /// sırasındadır. Böylece <c>regex</c> kalan somut yol da onu eşleştiren şablonlu yoldan önce denenir. Şablonsuz yol
    /// belgede yazıldığı gibi <c>exact</c> olur; <paramref name="basePath"/> altında <c>exact</c> olamayan yol kaçışlanmış
    /// <c>regex</c>'tir. Hiç operasyon yoksa ya da <see cref="MaxEndpoints"/> aşılırsa 422 ERR-804 (<c>$.paths</c>)
    /// fırlatır.
    /// </summary>
    public static IReadOnlyList<ApiEndpoint> MapEndpoints(OpenApiPaths? paths, string basePath)
    {
        ArgumentNullException.ThrowIfNull(basePath);
        var literal = new List<ApiEndpoint>();
        var templated = new List<ApiEndpoint>();
        foreach (var (path, item) in paths ?? [])
        {
            // Başvurulu yol öğesi (3.1) çözülemiyorsa Operations null'dır; dış başvurular yüklenmez.
            if (item?.Operations is not { Count: > 0 } operations)
            {
                continue;
            }

            var methods = new List<string>(MethodOrder.Length);
            foreach (var method in MethodOrder)
            {
                if (operations.ContainsKey(method))
                {
                    methods.Add(method.Method);
                }
            }

            if (methods.Count == 0)
            {
                continue;
            }

            if (literal.Count + templated.Count == MaxEndpoints)
            {
                throw ProxyImporter.Invalid(PathsPath, ConfigErrorCodes.OutOfRange, TooManyEndpointsMessage);
            }

            var pattern = ToRegex(path, out var isTemplated);
            (isTemplated ? templated : literal).Add(!isTemplated && CanBeExact(path, basePath)
                ? new ApiEndpoint { Path = path, Match = PathMatchType.Exact, Methods = methods }
                : new ApiEndpoint { Path = pattern, Match = PathMatchType.Regex, Methods = methods });
        }

        if (literal.Count + templated.Count == 0)
        {
            throw ProxyImporter.Invalid(PathsPath, ManagementErrorCodes.NoOperations, NoOperationsMessage);
        }

        return [.. literal, .. templated];
    }

    /// <summary>Mutlak http ya da https URL'si. Unix'te <c>/v1</c> gibi yollar mutlak <c>file</c> URI'si sayılır; şema bu yüzden denetlenir.</summary>
    internal static bool TryParseHttpUrl(string value, [NotNullWhen(true)] out Uri? uri) =>
        Uri.TryCreate(value, UriKind.Absolute, out uri)
        && (string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal)
            || string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.Ordinal));

    // Doğrulamanın exact için reddedeceği yol regex kalır: exact'e geçiş hiçbir belgeyi yeni bir hatayla reddettirmez
    // (K-040 (j)). Kurallar Core'dadır; burada yalnız sorulur.
    private static bool CanBeExact(string path, string basePath) =>
        EndpointRoute.IsValidExactPath(path) && !(basePath is "/" && ReservedPaths.IsReserved(path));

    private static int EndOfPath(string url)
    {
        var end = url.AsSpan().IndexOfAny('?', '#');
        return end < 0 ? url.Length : end;
    }
}
