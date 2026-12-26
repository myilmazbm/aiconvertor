using System.Text;
using System.Text.Json;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.Api.Contracts.Problems;
using AiConvertor.Api.Contracts.Proxies;
using AiConvertor.ControlPlane.Http;
using AiConvertor.Core.Configuration;
using Microsoft.OpenApi;
using Microsoft.OpenApi.Reader;

namespace AiConvertor.ControlPlane.Proxies;

/// <summary>İçe aktarmanın sonucu: henüz doğrulanmamış proxy taslağı ve belgenin sürümü (<c>3.0</c>, <c>3.1</c>, <c>2.0</c>).</summary>
internal sealed record ImportedProxy(ApiProxy Proxy, string SpecificationVersion);

/// <summary>
/// API tanımını (OpenAPI 3.x ya da Swagger 2.0; JSON ya da YAML) proxy taslağına çevirir (T-M4-10; docs/yonetim-api.md
/// "İçe aktarma"). Sıra: biçim tanıma, ön tarama, ayrıştırma, hedef, tanılama hataları, endpoint'ler. Hatalar 422
/// ERR-804'tür; mesajlar sabittir ve belgenin içeriğini ya da kütüphanenin mesajını taşımaz. Belge yalnız bellekten
/// okunur ve hiçbir dış başvuru yüklenmez.
/// </summary>
internal static class ProxyImporter
{
    /// <summary>JSON ve YAML'da izin verilen en büyük iç içelik.</summary>
    internal const int MaxDepth = YamlPreScanner.MaxDepth;

    /// <summary>
    /// JSON ve YAML'da izin verilen en çok düğüm (T-M9e-04 Karar 1; 4G-6). Anahtarlar ve değerler birlikte sayılır.
    /// Sınır 5 MiB içerik sınırına göre seçilir: üretecin yoğunluğundaki belgede bağlayıcı sınır içerik sınırıdır;
    /// daha yoğun belge 5 MiB'tan önce bu sınıra takılabilir. Ayrıştırmanın tepe belleği böylece belge başına sınırlıdır.
    /// </summary>
    internal const int MaxNodes = 850_000;

    /// <summary>Tanılama hatalarından yanıta yazılanların en çok sayısı.</summary>
    internal const int MaxErrors = 20;

    internal const string RootPath = "$";
    internal const string TargetsPath = "$.targets";
    internal const string TooDeepMessage = "The API description is nested too deeply.";
    internal const string TooManyNodesMessage = "The API description has too many nodes.";
    internal const string ErrorMessage = "The API description has an error at this location.";
    internal const string AnchorMessage = "YAML anchors and aliases are not supported.";
    internal const string MissingTargetMessage = "A target URL could not be derived; provide targets.";

    private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false);

    private static ReadOnlySpan<byte> Utf8Bom => [0xEF, 0xBB, 0xBF];

    private static ReadOnlySpan<byte> JsonWhitespace => " \t\r\n"u8;

    /// <summary>
    /// <paramref name="source"/>'u (UTF-8, isteğe bağlı BOM) içe aktarır. <paramref name="request"/>'in <c>proxy_id</c>,
    /// <c>name</c>, <c>base_path</c> ve <c>targets</c> alanları kullanılır; verilmeyen alanlar belgeden türetilir.
    /// </summary>
    /// <exception cref="ManagementProblemException">422 ERR-804.</exception>
    public static ImportedProxy Import(byte[] source, ProxyImportRequest request)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(request);

        var start = source.AsSpan().StartsWith(Utf8Bom) ? Utf8Bom.Length : 0;
        var json = IsJson(source.AsSpan(start));
        try
        {
            switch (json ? ScanJson(source.AsSpan(start)) : ScanYaml(source, start))
            {
                case PreScanResult.TooDeep:
                    throw Invalid(RootPath, ConfigErrorCodes.OutOfRange, TooDeepMessage);
                case PreScanResult.TooManyNodes:
                    throw Invalid(RootPath, ConfigErrorCodes.OutOfRange, TooManyNodesMessage);
                case PreScanResult.Anchor:
                    throw Invalid(RootPath, ManagementErrorCodes.UnsupportedYamlAnchor, AnchorMessage);
                case PreScanResult.SyntaxError:
                    throw Invalid(RootPath, ManagementErrorCodes.InvalidOpenApi, ErrorMessage);
            }

            var result = Parse(source, start, json);
            return Map(result.Document, result.Diagnostic, request);
        }
        catch (Exception ex) when (ex is not ManagementProblemException)
        {
            // Kütüphane güvenilmeyen belgeyi ayrıştırır ve bazı bozuk girdilerde istisna fırlatır (ör. userinfo'lu
            // Swagger 2 host'u). Başvurular tembel çözülür; çok uzun başvuru zinciri erişimde fırlatır.
            throw Invalid(RootPath, ManagementErrorCodes.InvalidOpenApi, ErrorMessage);
        }
    }

    /// <summary>Tek hatalı 422 ERR-804.</summary>
    internal static ManagementProblemException Invalid(string path, string code, string message) =>
        new(ManagementErrors.ApiDescriptionInvalid, [new ProblemError { Path = path, Code = code, Message = message }]);

    /// <summary>
    /// Kütüphanenin tanılama hatalarından 422 ERR-804: en çok <see cref="MaxErrors"/> hata, yol başına bir kez. Yol
    /// hatanın JSON Pointer'ıdır (<c>#/…</c>); pointer yoksa ya da bu biçimde değilse <c>$</c>'dır.
    /// </summary>
    internal static ManagementProblemException DocumentErrors(IEnumerable<OpenApiError>? errors)
    {
        var paths = new List<string>();
        foreach (var error in errors ?? [])
        {
            var path = error.Pointer is { } pointer && pointer.StartsWith("#/", StringComparison.Ordinal)
                ? pointer
                : RootPath;
            if (!paths.Contains(path, StringComparer.Ordinal))
            {
                paths.Add(path);
                if (paths.Count == MaxErrors)
                {
                    break;
                }
            }
        }

        if (paths.Count == 0)
        {
            paths.Add(RootPath);
        }

        return new ManagementProblemException(ManagementErrors.ApiDescriptionInvalid,
            [.. paths.Select(path => new ProblemError
            {
                Path = path, Code = ManagementErrorCodes.InvalidOpenApi, Message = ErrorMessage,
            })]);
    }

    /// <summary>BOM'dan sonraki ilk boşluk olmayan bayt <c>{</c> ise JSON'dur; değilse YAML.</summary>
    internal static bool IsJson(ReadOnlySpan<byte> document)
    {
        var index = document.IndexOfAnyExcept(JsonWhitespace);
        return index >= 0 && document[index] == (byte)'{';
    }

    /// <summary>
    /// JSON'u yorumsuz ve katı okur. <see cref="MaxDepth"/>'ten derin nesne ya da dizi <see cref="PreScanResult.TooDeep"/>,
    /// sözdizimi hatası <see cref="PreScanResult.SyntaxError"/>'dır. <c>EndObject</c> ve <c>EndArray</c> dışındaki her
    /// belirteç (nesne ve dizi başı, özellik adı, dize, sayı, true, false, null) bir düğümdür; <see cref="MaxNodes"/>'u
    /// aşan sayı <see cref="PreScanResult.TooManyNodes"/>'dır. İlk sınır aşımında durur.
    /// </summary>
    internal static PreScanResult ScanJson(ReadOnlySpan<byte> json) => ScanJson(json, out _);

    /// <summary>
    /// <see cref="ScanJson(ReadOnlySpan{byte})"/>; <paramref name="nodes"/> taramanın durduğu yere dek sayılan düğümdür
    /// (testler ve T-M9e-04 KK-1'in kayıt sayıları).
    /// </summary>
    internal static PreScanResult ScanJson(ReadOnlySpan<byte> json, out int nodes)
    {
        // Okuyucunun sınırı bir fazladır: aşım önce buradaki denetimde görülür ve sözdizimi hatasından ayrılır.
        var reader = new Utf8JsonReader(json, new JsonReaderOptions
        {
            MaxDepth = MaxDepth + 1,
            CommentHandling = JsonCommentHandling.Disallow,
        });
        nodes = 0;
        try
        {
            while (reader.Read())
            {
                var token = reader.TokenType;
                if ((token is JsonTokenType.StartObject or JsonTokenType.StartArray) && reader.CurrentDepth >= MaxDepth)
                {
                    return PreScanResult.TooDeep;
                }

                if (token is not (JsonTokenType.EndObject or JsonTokenType.EndArray) && ++nodes > MaxNodes)
                {
                    return PreScanResult.TooManyNodes;
                }
            }
        }
        catch (JsonException)
        {
            return PreScanResult.SyntaxError;
        }

        return PreScanResult.Accepted;
    }

    private static PreScanResult ScanYaml(byte[] source, int start)
    {
        using var reader = new StreamReader(new MemoryStream(source, start, source.Length - start, writable: false),
            Utf8, detectEncodingFromByteOrderMarks: false);
        return YamlPreScanner.Scan(reader);
    }

    private static ReadResult Parse(byte[] source, int start, bool json)
    {
        // Dış başvurular yüklenmez; özel yükleyici derinlemesine savunmadır (file:// dahil). Kütüphanenin URL'den
        // yükleme API'si ve HttpClient ayarı kullanılmaz: girdi yalnız bellekteki akıştır.
        var settings = new OpenApiReaderSettings
        {
            LoadExternalRefs = false,
            CustomExternalLoader = RejectingStreamLoader.Instance,
        };
        settings.AddYamlReader();
        using var stream = new MemoryStream(source, start, source.Length - start, writable: false);
        return OpenApiDocument.Load(stream, json ? OpenApiConstants.Json : OpenApiConstants.Yaml, settings);
    }

    // Hedef kararı tanılama hatalarından önce verilir: kütüphane Swagger 2'de "${X}.example.com" gibi geçersiz host'u
    // tanılama hatası sayar ve sunucu üretmez. Hedefin türetilemediği bu durumda eyleme dönük hata missing_target'tır.
    private static ImportedProxy Map(OpenApiDocument? document, OpenApiDiagnostic? diagnostic, ProxyImportRequest request)
    {
        var version = diagnostic?.SpecificationVersion switch
        {
            OpenApiSpecVersion.OpenApi2_0 => "2.0",
            OpenApiSpecVersion.OpenApi3_0 => "3.0",
            OpenApiSpecVersion.OpenApi3_1 => "3.1",
            _ => null,
        };
        if (document is null || diagnostic is null || version is null)
        {
            throw DocumentErrors(diagnostic?.Errors);
        }

        var serverUrl = OpenApiEndpointMapper.SelectServerUrl(document, diagnostic.SpecificationVersion);
        var targets = request.Targets;
        if (targets is null)
        {
            var target = OpenApiEndpointMapper.DeriveTarget(serverUrl)
                ?? throw Invalid(TargetsPath, ManagementErrorCodes.MissingTarget, MissingTargetMessage);
            targets = [target];
        }

        if (diagnostic.Errors.Count > 0)
        {
            throw DocumentErrors(diagnostic.Errors);
        }

        var basePath = request.BasePath ?? OpenApiEndpointMapper.DeriveBasePath(serverUrl);
        var proxy = new ApiProxy
        {
            Id = request.ProxyId,
            Name = request.Name ?? OpenApiEndpointMapper.DeriveName(document.Info?.Title, request.ProxyId),
            Type = ProxyType.Rest,
            BasePath = basePath,
            Endpoints = OpenApiEndpointMapper.MapEndpoints(document.Paths, basePath),
            Upstream = new Upstream { Targets = [.. targets.Select(url => new Target { Url = url })] },
        };
        return new ImportedProxy(proxy, version);
    }

    /// <summary>Her çağrıda reddeden yükleyici: <c>LoadExternalRefs</c> açılsa da hiçbir başvuru yüklenmez.</summary>
    private sealed class RejectingStreamLoader : IStreamLoader
    {
        public static RejectingStreamLoader Instance { get; } = new();

        public Task<Stream> LoadAsync(Uri baseUrl, Uri uri, CancellationToken cancellationToken) =>
            Task.FromException<Stream>(new InvalidOperationException("External references are not loaded."));
    }
}
