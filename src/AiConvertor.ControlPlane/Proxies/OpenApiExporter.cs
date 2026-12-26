using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using AiConvertor.Core.Configuration;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.ControlPlane.Proxies;

/// <summary>
/// Dağıtılmış proxy'den OpenAPI 3.0.3 belgesi üretir (FR-1.5, K-040 (k); docs/yonetim-api.md "OpenAPI üretimi"). Saf ve
/// belirlenimcidir: aynı proxy, revizyon ve erişim adresi aynı baytları verir. Yalnız ad, taban yolları ve endpoint'lerin
/// yolu ile metotları yazılır; hedef URL, politika, host ve başlık ölçütü yazılmaz, değişken çözülmez. Endpoint'in sınıfı
/// <see cref="EndpointRoute"/>'tan okunur.
/// </summary>
internal static class OpenApiExporter
{
    internal const string SpecificationVersion = "3.0.3";
    internal const string ResponseDescription = "Response of the upstream service.";

    /// <summary>İşlemin uzantısı: alt yollar da eşleşir. Tek değeri <see cref="PathMatch"/>'tir.</summary>
    internal const string MatchExtension = "x-aiconvertor-match";

    /// <summary>Belge yolu olarak yazılamayan endpoint'lerin kök listesi; boşken de yazılır.</summary>
    internal const string UnmappedExtension = "x-aiconvertor-unmapped-endpoints";

    private const string PathMatch = "path";
    private const string ParameterPrefix = "p";

    private static readonly SearchValues<char> TemplateChars = SearchValues.Create("{}");
    private static readonly string[] AllMethods = [.. OpenApiEndpointMapper.MethodOrder.Select(m => m.Method)];

    /// <summary>
    /// <paramref name="proxy"/>'nin belgesi (UTF-8 JSON). <paramref name="accessUrl"/> ortamın erişim adresidir (sonunda
    /// <c>/</c> yoktur); null ise sunucular göreli taban yollarıdır.
    /// </summary>
    public static byte[] Export(ApiProxy proxy, long revision, string? accessUrl)
    {
        ArgumentNullException.ThrowIfNull(proxy);

        // İki koleksiyon da tanım sırasını korur; belgenin bayt kararlılığı buna dayanır.
        var paths = new OrderedDictionary<string, PathItem>(StringComparer.Ordinal);
        var unmapped = new List<(ApiEndpoint Endpoint, EndpointRouteKind Kind)>();
        foreach (var endpoint in proxy.Endpoints)
        {
            var kind = EndpointRoute.Create(proxy.BasePath, endpoint).Kind;
            var parameters = 0;
            var key = kind switch
            {
                // '{' ve '}' OpenAPI yolunda parametre demektir; düz yolda metindir ve orada yazılamaz.
                EndpointRouteKind.Path or EndpointRouteKind.Exact =>
                    endpoint.Path.AsSpan().ContainsAny(TemplateChars) ? null : endpoint.Path,
                EndpointRouteKind.Regex => ToTemplate(endpoint.Path, out parameters),
                _ => null,
            };
            if (key is null)
            {
                unmapped.Add((endpoint, kind));
                continue;
            }

            if (!paths.TryGetValue(key, out var item))
            {
                item = new PathItem(parameters);
                paths.Add(key, item);
            }

            foreach (var method in endpoint.Methods.Count == 0 ? AllMethods : endpoint.Methods)
            {
                item.MatchesSubpaths[method] =
                    kind == EndpointRouteKind.Path || item.MatchesSubpaths.GetValueOrDefault(method);
            }
        }

        // Girintisiz yazılır: girintinin satır sonu platforma bağlıdır ve baytları değiştirirdi.
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("openapi", SpecificationVersion);
            writer.WriteStartObject("info");
            writer.WriteString("title", proxy.Name);
            writer.WriteString("version", revision.ToString(CultureInfo.InvariantCulture));
            writer.WriteEndObject();
            WriteServers(writer, proxy, accessUrl);
            WritePaths(writer, paths);
            WriteUnmapped(writer, unmapped);
            writer.WriteEndObject();
        }

        return buffer.WrittenSpan.ToArray();
    }

    /// <summary>
    /// İçe aktarıcı biçimindeki desenin yol şablonu; parametreler soldan sağa <c>p1</c>, <c>p2</c> … olur (ör.
    /// <c>/files/[^/]+\.json</c> → <c>/files/{p1}.json</c>). Desen, şablonun <see cref="OpenApiEndpointMapper.ToRegex"/>
    /// karşılığı değilse null: başka bir desendir ve şablon onun eşlediği yolları anlatmaz.
    /// </summary>
    internal static string? ToTemplate(string pattern, out int parameters)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        var literals = pattern.Split(OpenApiEndpointMapper.ParameterPattern);
        parameters = literals.Length - 1;
        var template = new StringBuilder(pattern.Length);
        try
        {
            template.Append(Regex.Unescape(literals[0]));
            for (var i = 1; i < literals.Length; i++)
            {
                template.Append('{').Append(ParameterName(i)).Append('}').Append(Regex.Unescape(literals[i]));
            }
        }
        catch (ArgumentException)
        {
            // Geri açılamayan kaçış (ör. sınıf kısaltması): içe aktarıcı böyle bir desen yazmaz.
            return null;
        }

        // Belge yolu '/' ile başlamak zorundadır; başlamayan desen içe aktarmadan gelmiş olamaz.
        var result = template.ToString();
        return result.StartsWith('/')
            && string.Equals(OpenApiEndpointMapper.ToRegex(result, out _), pattern, StringComparison.Ordinal)
                ? result
                : null;
    }

    private static void WriteServers(Utf8JsonWriter writer, ApiProxy proxy, string? accessUrl)
    {
        writer.WriteStartArray("servers");
        foreach (var basePath in EndpointRoute.BasePaths(proxy))
        {
            // Kök dışındaki taban yolu '/' ile bitmez: kırpma yalnız kök taban yolunda erişim adresinin kendisini bırakır.
            var url = accessUrl + EncodePath(basePath).TrimEnd('/');
            writer.WriteStartObject();
            writer.WriteString("url", url.Length == 0 ? "/" : url);
            writer.WriteEndObject();
        }

        writer.WriteEndArray();
    }

    private static void WritePaths(Utf8JsonWriter writer, OrderedDictionary<string, PathItem> paths)
    {
        writer.WriteStartObject("paths");
        foreach (var (path, item) in paths)
        {
            writer.WriteStartObject(path);
            if (item.Parameters > 0)
            {
                WriteParameters(writer, item.Parameters);
            }

            foreach (var method in AllMethods)
            {
                if (item.MatchesSubpaths.TryGetValue(method, out var matchesSubpaths))
                {
                    WriteOperation(writer, method, matchesSubpaths);
                }
            }

            writer.WriteEndObject();
        }

        writer.WriteEndObject();
    }

    private static void WriteParameters(Utf8JsonWriter writer, int count)
    {
        writer.WriteStartArray("parameters");
        for (var i = 1; i <= count; i++)
        {
            writer.WriteStartObject();
            writer.WriteString("name", ParameterName(i));
            writer.WriteString("in", "path");
            writer.WriteBoolean("required", true);
            writer.WriteStartObject("schema");
            writer.WriteString("type", "string");
            writer.WriteEndObject();
            writer.WriteEndObject();
        }

        writer.WriteEndArray();
    }

    private static void WriteOperation(Utf8JsonWriter writer, string method, bool matchesSubpaths)
    {
        writer.WriteStartObject(method.ToLowerInvariant());
        if (matchesSubpaths)
        {
            writer.WriteString(MatchExtension, PathMatch);
        }

        writer.WriteStartObject("responses");
        writer.WriteStartObject("default");
        writer.WriteString("description", ResponseDescription);
        writer.WriteEndObject();
        writer.WriteEndObject();
        writer.WriteEndObject();
    }

    private static void WriteUnmapped(Utf8JsonWriter writer, List<(ApiEndpoint Endpoint, EndpointRouteKind Kind)> unmapped)
    {
        writer.WriteStartArray(UnmappedExtension);
        foreach (var (endpoint, kind) in unmapped)
        {
            writer.WriteStartObject();
            writer.WriteString("path", endpoint.Path);

            // Snapshot'taki match değeri: önek, sondaki yıldızla yazılmış bir path endpoint'idir.
            writer.WriteString("match", kind switch
            {
                EndpointRouteKind.Regex => "regex",
                EndpointRouteKind.Exact => "exact",
                _ => PathMatch,
            });
            writer.WriteStartArray("methods");
            foreach (var method in endpoint.Methods)
            {
                writer.WriteStringValue(method);
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
        }

        writer.WriteEndArray();
    }

    // Taban yolu çözülmüş metindir: '%' önce kodlanır, yoksa PathString "%7B" gibi bir metni kodlanmış sayıp bırakırdı.
    private static string EncodePath(string path) =>
        new PathString(path.Replace("%", "%25", StringComparison.Ordinal)).ToUriComponent();

    private static string ParameterName(int number) => ParameterPrefix + number.ToString(CultureInfo.InvariantCulture);

    /// <summary>
    /// Bir belge yolunda birleşen endpoint'ler: şablonun parametre sayısı ve metot başına, metodu taşıyan endpoint'lerden
    /// birinin alt yolları da yakalayıp yakalamadığı.
    /// </summary>
    private sealed record PathItem(int Parameters)
    {
        public Dictionary<string, bool> MatchesSubpaths { get; } = new(StringComparer.Ordinal);
    }
}
