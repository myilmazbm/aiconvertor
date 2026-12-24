using System.Net.Http.Headers;
using System.Text.Json;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Http;
using AiConvertor.Policies.Configuration;
using AiConvertor.Spi.Policies;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Policies.Transformation;

/// <summary>
/// <c>header-transform</c>: backend isteğinde, istemci yanıtında ve Gateway'in ürettiği hata yanıtında başlık ekler,
/// değiştirir ya da çıkarır.
/// </summary>
internal sealed class HeaderTransformPolicyFactory : IPolicyFactory
{
    internal const int MaxEntries = 32;
    internal const int MaxNameLength = 256;
    internal const int MaxValueLength = 8192;
    internal const string InvalidNameMessage = "Header name must be an RFC 9110 token of 1 to 256 characters.";
    internal const string ForbiddenMessage = "Header is managed by the gateway or HTTP client and cannot be changed.";
    internal const string InvalidHeaderValueMessage =
        "Header value must be at most 8192 characters and contain only HTAB or 0x20-0x7E.";

    private const string Request = "request";
    private const string Response = "response";
    private const string ErrorResponse = "error_response";

    // Gateway'in yazdığı başlıklar (T-M1-07) ve HttpRequestHeaders'ın içerik başlıkları: onları istek koleksiyonunda silmek
    // istisna fırlatır, eklemek sessizce başarısız olur. Gateway'in sildiği başlıklar GatewayRemovedHeaders'tan gelir
    // (2G-3); yasak liste böylece silinen listenin yapıca üst kümesidir.
    private static readonly string[] ForbiddenNames =
    [
        "Host", "Connection", "Keep-Alive", "Proxy-Connection", "TE", "Trailer", "Transfer-Encoding", "Upgrade",
        "Expect", "X-Correlation-ID", "traceparent", "tracestate", "Allow", "Expires", "Last-Modified",
    ];

    // Gateway'in hata yanıtında yazdığı ve hata aşamasından sonra geri yüklediği adlar (docs/politikalar.md "Hata
    // aşaması" → Ayrılmış adlar); genel yasak listede olmayanlar. Yapılandırma onları yükleme anında reddeder: değişiklik
    // sessizce geri alınırdı.
    private static readonly string[] ErrorResponseReservedNames = ["X-Content-Type-Options", "Retry-After"];

    public string Type => "header-transform";

    public PolicyCategory Category => PolicyCategory.Transformation;

    public PolicyBodyAccess BodyAccess => PolicyBodyAccess.None;

    public IReadOnlyList<ConfigError> Validate(JsonElement config, string configPath) =>
        Read(config, configPath, out _).Errors;

    public IPolicy Create(JsonElement config, PolicyCreateContext context) =>
        Read(config, "$", out var operations).HasErrors
            ? throw new InvalidOperationException("Policy config is invalid.")
            : new HeaderTransformPolicy(operations.Request, operations.Response, operations.ErrorResponse);

    /// <summary>Ad kuralı yasak kuralından önce denetlenir.</summary>
    internal static ValueIssue? CheckName(string name) =>
        name.Length > MaxNameLength || !HttpGrammar.IsToken(name)
            ? new ValueIssue(ConfigErrorCodes.InvalidValue, InvalidNameMessage)
            : IsForbidden(name) ? new ValueIssue(ConfigErrorCodes.ForbiddenHeader, ForbiddenMessage) : null;

    /// <summary><c>error_response</c>'un ad kuralı: <see cref="CheckName"/> ve hata yanıtının ayrılmış adları.</summary>
    internal static ValueIssue? CheckErrorResponseName(string name) =>
        CheckName(name) ?? (Contains(ErrorResponseReservedNames, name)
            ? new ValueIssue(ConfigErrorCodes.ForbiddenHeader, ForbiddenMessage)
            : null);

    // '_' içeren ad CGI, WSGI ve PHP'de '-' ile aynı değişkene eşlenir (ör. X_Forwarded_For); hepsi yasaktır.
    private static bool IsForbidden(string name) =>
        name.StartsWith("X-Forwarded-", StringComparison.OrdinalIgnoreCase)
        || name.StartsWith("Content-", StringComparison.OrdinalIgnoreCase)
        || name.Contains('_', StringComparison.Ordinal)
        || Contains(ForbiddenNames, name)
        || Contains(GatewayRemovedHeaders.Names, name);

    private static bool Contains(IReadOnlyList<string> names, string name)
    {
        foreach (var candidate in names)
        {
            if (candidate.Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static PolicyConfigReader Read(JsonElement config, string path, out HeaderTransformOperations operations)
    {
        var reader = new PolicyConfigReader();
        operations = new HeaderTransformOperations(HeaderOperations.Empty, HeaderOperations.Empty,
            HeaderOperations.Empty);
        if (!reader.BeginObject(config, path, [Request, Response, ErrorResponse]))
        {
            return reader;
        }

        operations = new HeaderTransformOperations(
            ReadDirection(config, path, Request, CheckName, reader),
            ReadDirection(config, path, Response, CheckName, reader),
            ReadDirection(config, path, ErrorResponse, CheckErrorResponseName, reader));

        // Alanlar arası kurallar yalnız alan hatası yoksa çalışır; "hiç işlem yok" kuralı üç bölümü sayar.
        if (!reader.HasErrors && operations.Request.Count + operations.Response.Count
            + operations.ErrorResponse.Count == 0)
        {
            reader.Add(path, ConfigErrorCodes.InvalidPolicyConfig, "At least one header operation is required.");
        }
        else if (!reader.HasErrors)
        {
            CheckDuplicates(operations.Request, PolicyConfigReader.Child(path, Request), reader);
            CheckDuplicates(operations.Response, PolicyConfigReader.Child(path, Response), reader);
            CheckDuplicates(operations.ErrorResponse, PolicyConfigReader.Child(path, ErrorResponse), reader);
        }

        return reader;
    }

    private static HeaderOperations ReadDirection(JsonElement config, string path, string name,
        Func<string, ValueIssue?> checkName, PolicyConfigReader reader)
    {
        if (!reader.TryReadObject(config, path, name, out var direction, out var directionPath)
            || !reader.BeginObject(direction, directionPath, ["set", "remove"]))
        {
            return HeaderOperations.Empty;
        }

        var set = ReadSet(direction, directionPath, checkName, reader);
        var remove = reader.ReadStringArray(direction, directionPath, "remove", MaxEntries, checkName);
        return new HeaderOperations(set, remove);
    }

    private static KeyValuePair<string, string>[] ReadSet(JsonElement direction, string directionPath,
        Func<string, ValueIssue?> checkName, PolicyConfigReader reader)
    {
        if (!reader.TryReadObject(direction, directionPath, "set", out var setObject, out var setPath))
        {
            return [];
        }

        // Dizideki gibi: sınır aşılırsa girdiler denetlenmez.
        if (setObject.GetPropertyCount() > MaxEntries)
        {
            reader.Add(setPath, ConfigErrorCodes.OutOfRange, PolicyConfigReader.TooManyItemsMessage);
            return [];
        }

        // Girdi başına tek hata: ad (geçersiz ad yola giremediği için üst yolda), yasak ad, değer tipi, değer kuralı.
        var set = new List<KeyValuePair<string, string>>();
        foreach (var entry in setObject.EnumerateObject())
        {
            var path = PolicyConfigReader.Child(setPath, entry.Name);
            if (checkName(entry.Name) is { } issue)
            {
                reader.Add(issue.Code == ConfigErrorCodes.InvalidValue ? setPath : path, issue.Code, issue.Message);
            }
            else if (entry.Value.ValueKind != JsonValueKind.String)
            {
                reader.Add(path, ConfigErrorCodes.InvalidPolicyConfig, PolicyConfigReader.NotStringMessage);
            }
            else if (entry.Value.GetString() is not { Length: <= MaxValueLength } value
                || !HttpGrammar.IsFieldValue(value))
            {
                // CR, LF ve NUL başlığı böler; öteki denetim karakterlerini Kestrel yanıtta çalışma anında reddeder; ASCII
                // dışı karakterin kodlaması istemciye ve backend'e göre değişir. Bu yüzden değer yükleme anında reddedilir.
                reader.Add(path, ConfigErrorCodes.InvalidValue, InvalidHeaderValueMessage);
            }
            else
            {
                set.Add(new KeyValuePair<string, string>(entry.Name, value));
            }
        }

        return [.. set];
    }

    // Sıra: set içinde yineleme, remove içinde yineleme, hem set'te hem remove'da geçen ad; hata sonraki öğededir.
    private static void CheckDuplicates(HeaderOperations operations, string directionPath, PolicyConfigReader reader)
    {
        var setPath = PolicyConfigReader.Child(directionPath, "set");
        var removePath = PolicyConfigReader.Child(directionPath, "remove");
        void Duplicate(string path) => reader.Add(path, ConfigErrorCodes.InvalidPolicyConfig, "Duplicate header name.");

        var setNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, _) in operations.Set)
        {
            if (!setNames.Add(name))
            {
                Duplicate(PolicyConfigReader.Child(setPath, name));
            }
        }

        var removeNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var k = 0; k < operations.Remove.Length; k++)
        {
            if (!removeNames.Add(operations.Remove[k]))
            {
                Duplicate(PolicyConfigReader.Item(removePath, k));
            }
        }

        for (var k = 0; k < operations.Remove.Length; k++)
        {
            if (setNames.Contains(operations.Remove[k]))
            {
                Duplicate(PolicyConfigReader.Item(removePath, k));
            }
        }
    }
}

/// <summary>Bir yönün Create'te hazırlanmış işlemleri; istek yolunda ayrıştırma ya da ayırma yapılmaz.</summary>
/// <remarks>Record metni dizilerin tip adını yazar, içeriğini (secret taşıyabilen değerleri) yazmaz.</remarks>
internal sealed record HeaderOperations(KeyValuePair<string, string>[] Set, string[] Remove)
{
    /// <summary>İşlemsiz yön (bölüm yazılmamış).</summary>
    public static HeaderOperations Empty { get; } = new([], []);

    /// <summary>Yöndeki işlem sayısı.</summary>
    public int Count => Set.Length + Remove.Length;
}

/// <summary>Üç bölümün okunmuş işlemleri: backend isteği, backend yanıtı ve Gateway hata yanıtı.</summary>
internal readonly record struct HeaderTransformOperations(
    HeaderOperations Request, HeaderOperations Response, HeaderOperations ErrorResponse);

/// <summary>
/// Her yönde önce <c>remove</c>, sonra <c>set</c> uygulanır; set var olan tüm değerlerin yerine tek değer yazar.
/// <c>request</c> backend isteği, <c>response</c> backend yanıtı, <c>error_response</c> Gateway'in ürettiği hata yanıtı
/// içindir.
/// </summary>
internal sealed class HeaderTransformPolicy(HeaderOperations request, HeaderOperations response,
    HeaderOperations errorResponse) : IPolicy
{
    // Gateway başlık kurallarından sonra ve upstream denemesi başına çağrılır; remove-sonra-set idempotenttir.
    public ValueTask OnBackendRequestAsync(PolicyContext context, HttpRequestHeaders headers,
        CancellationToken cancellationToken)
    {
        foreach (var name in request.Remove)
        {
            Remove(headers, name);
        }

        foreach (var (name, value) in request.Set)
        {
            Remove(headers, name);
            headers.TryAddWithoutValidation(name, value);
        }

        return ValueTask.CompletedTask;
    }

    public ValueTask OnResponseAsync(PolicyContext context, CancellationToken cancellationToken)
    {
        Apply(context.HttpContext.Response.Headers, response);
        return ValueTask.CompletedTask;
    }

    /// <summary>
    /// Hata aşaması (FR-4.2 Hata Hattı). Kaynak Gateway ise <c>error_response</c> uygulanır: politika reddi, iletim
    /// hataları, 502, 503 ve 504. Kaynak Backend ise (FR-2.9 koşuluna uyan backend yanıtı) yanıt aşamasındaki gibi
    /// <c>response</c> uygulanır; kanca geçersiz kılındığı için varsayılan köprü çalışmaz ve politika onu kendisi çağırır.
    /// </summary>
    public ValueTask OnErrorResponseAsync(PolicyContext context, PolicyErrorResponse error,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(error);
        if (error.Source == PolicyErrorSource.Backend)
        {
            return OnResponseAsync(context, cancellationToken);
        }

        Apply(context.HttpContext.Response.Headers, errorResponse);
        return ValueTask.CompletedTask;
    }

    private static void Apply(IHeaderDictionary headers, HeaderOperations operations)
    {
        foreach (var name in operations.Remove)
        {
            headers.Remove(name);
        }

        foreach (var (name, value) in operations.Set)
        {
            headers.Remove(name);
            headers[name] = value;
        }
    }

    // NonValidated.Contains değerleri ayrıştırmaz; ad yoksa Remove çağrılmaz.
    private static void Remove(HttpRequestHeaders headers, string name)
    {
        if (headers.NonValidated.Contains(name))
        {
            headers.Remove(name);
        }
    }
}
