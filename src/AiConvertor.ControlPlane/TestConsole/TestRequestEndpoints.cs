using System.Collections.Frozen;
using System.Globalization;
using System.Text;
using System.Text.Json;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Common;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.Api.Contracts.Problems;
using AiConvertor.Api.Contracts.TestConsole;
using AiConvertor.ControlPlane.Audit;
using AiConvertor.ControlPlane.Configuration;
using AiConvertor.ControlPlane.Deployment;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Hosting;
using AiConvertor.ControlPlane.Http;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Http;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace AiConvertor.ControlPlane.TestConsole;

/// <summary>
/// <c>POST /v1/environments/{environment}/test-requests</c> (işlem 58, <c>operator</c>; FR-11.4 çekirdeği,
/// docs/yonetim-api.md "Test isteği"). Sıra: ortam (404), gövde (415, 413, 400), alan kuralları (422), erişim adresi
/// (409 ERR-808), önek koruması (422), yuva (503 ERR-812, <see cref="TestRequestSlots"/>), gönderim
/// (<see cref="TestRequestSender"/>). Gönderimi denenen her istek <c>test.request</c> audit satırı yazar; başlık
/// değerleri, gövde ve sorgu audit'e yazılmaz. Alan sınırları <see cref="ManagementRequestLimits"/>'tendir.
/// </summary>
internal sealed class TestRequestEndpoints(
    IConfigStore store, ControlPlaneOptions options, TestRequestSender sender, TestRequestSlots slots)
{
    internal const string TestRequestAction = "test.request";

    internal const string MethodMessage = "Method must be an HTTP token of 1-32 characters.";
    internal const string PathMessage = "Path must be 1-2048 characters, start with a single '/' and contain no '#', "
        + "'\\', whitespace, control characters, '.' and '..' segments or an encoded '/' or '\\' before the query.";
    internal const string PrefixMessage = "Path must stay under the environment's access address.";
    internal const string HeadersMessage = "Headers must have at most 32 entries.";
    internal const string HeaderNameMessage = "Header name must be an HTTP token of 1-128 characters.";
    internal const string ForbiddenHeaderMessage = "The header is managed by the control plane and cannot be set.";
    internal const string HeaderValueMessage =
        "Header value must be at most 4096 characters of visible ASCII, space or horizontal tab.";
    internal const string BodyMessage = "Body must be at most 524288 bytes (UTF-8).";

    /// <summary>Yuva yokken (503 ERR-812) yanıtın <c>Retry-After</c> süresi.</summary>
    internal static readonly TimeSpan BusyRetryAfter = TimeSpan.FromSeconds(1);

    /// <summary>
    /// Kullanıcının veremediği başlıklar (büyük/küçük harf duyarsız): bağlantıyı ve çerçevelemeyi taşıma katmanı,
    /// <c>traceparent</c>'ı kontrol düzlemi yönetir.
    /// </summary>
    internal static readonly FrozenSet<string> ForbiddenHeaders = new[]
    {
        "Host", "Content-Length", "Transfer-Encoding", "Connection", "Keep-Alive", "Proxy-Connection",
        "Proxy-Authorization", "TE", "Trailer", "Upgrade", "Expect", "traceparent", "tracestate",
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    public static void Map(RouteGroupBuilder v1)
    {
        ArgumentNullException.ThrowIfNull(v1);
        v1.MapPost("/environments/{environment}/test-requests", context => Resolve(context).SendAsync(context));
    }

    internal async Task SendAsync(HttpContext context)
    {
        // Yol parametresi ad kuralına göre denetlenmez; ortam yoksa 404 döner. Ortam gövdeden önce denetlenir.
        var environment = context.Request.RouteValues["environment"] as string ?? "";
        var ct = context.RequestAborted;
        await using (var read = await store.BeginAsync(StoreAccess.Read, ct))
        {
            await DeploymentService.EnsureEnvironmentAsync(read, environment, ct);
        }

        var request = await ManagementRequest.ReadDtoAsync(context, ManagementJsonContext.Default.TestRequest);
        var body = Validate(request);
        var accessUrl = options.AccessUrl(environment)
            ?? throw new ManagementProblemException(ManagementErrors.NoAccessAddress);
        var target = Target(accessUrl, request.Path) ?? throw new ManagementProblemException(
            ManagementErrors.ValidationFailed, [Error("$.path", ConfigErrorCodes.InvalidValue, PrefixMessage)]);

        // Yuva yoksa istek gönderilmez ve audit yazılmaz; kabul beklemez.
        if (!slots.TryEnter())
        {
            throw new ManagementProblemException(ManagementErrors.TestRequestBusy, retryAfter: BusyRetryAfter);
        }

        TestResponse response;
        try
        {
            response = await SendInSlotAsync(environment, request, target, body);
        }
        catch (ManagementProblemException problem)
        {
            await AuditAsync(context, environment, request, "error", problem.Error.Code);
            throw;
        }

        await AuditAsync(context, environment, request, "status", response.Status);
        await ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, null,
            JsonSerializer.SerializeToUtf8Bytes(response, ManagementJsonContext.Default.TestResponse));
    }

    /// <summary>
    /// Alan kurallarını uygular ve gövdenin UTF-8 baytlarını döndürür (gövde yoksa null). <c>headers</c>'taki null öğe
    /// şemaya uymaz: 400 ERR-601. Alan hataları birlikte 422 ERR-602'dir: biçim ve uzunluk <c>invalid_value</c>, yasak
    /// başlık <c>forbidden_header</c>, 32'den çok başlık ve 524 288 baytı aşan gövde <c>out_of_range</c>. Sınırı aşan
    /// listenin öğeleri denetlenmez.
    /// </summary>
    internal static byte[]? Validate(TestRequest request)
    {
        var headers = request.Headers ?? [];
        for (var i = 0; i < headers.Count; i++)
        {
            if (headers[i] is null)
            {
                throw ManagementRequest.InvalidJson(new ConfigError(
                    Indexed("$.headers[{0}]", i), ConfigErrorCodes.InvalidJson, ManagementRequest.InvalidJsonMessage));
            }
        }

        var errors = new List<ProblemError>();
        if (request.Method.Length > ManagementRequestLimits.TestRequestMethodChars || !HttpGrammar.IsToken(request.Method))
        {
            errors.Add(Error("$.method", ConfigErrorCodes.InvalidValue, MethodMessage));
        }

        if (!IsValidPath(request.Path))
        {
            errors.Add(Error("$.path", ConfigErrorCodes.InvalidValue, PathMessage));
        }

        if (headers.Count > ManagementRequestLimits.TestRequestHeaders)
        {
            errors.Add(Error("$.headers", ConfigErrorCodes.OutOfRange, HeadersMessage));
        }

        for (var i = 0; i < headers.Count && headers.Count <= ManagementRequestLimits.TestRequestHeaders; i++)
        {
            var (name, value) = (headers[i].Name, headers[i].Value);
            if (name.Length > ManagementRequestLimits.TestRequestHeaderNameChars || !HttpGrammar.IsToken(name))
            {
                errors.Add(Error(Indexed("$.headers[{0}].name", i), ConfigErrorCodes.InvalidValue, HeaderNameMessage));
            }
            else if (ForbiddenHeaders.Contains(name))
            {
                errors.Add(Error(Indexed("$.headers[{0}].name", i), ConfigErrorCodes.ForbiddenHeader,
                    ForbiddenHeaderMessage));
            }

            if (value.Length > ManagementRequestLimits.TestRequestHeaderValueChars || !HttpGrammar.IsFieldValue(value))
            {
                errors.Add(Error(Indexed("$.headers[{0}].value", i), ConfigErrorCodes.InvalidValue, HeaderValueMessage));
            }
        }

        // Karakter sayısı bayt sayısının alt sınırıdır: sınırın çok üstündeki metin kodlanmadan reddedilir.
        var text = request.Body;
        const int maxBody = ManagementRequestLimits.TestRequestBodyBytes;
        if (text is not null && (text.Length > maxBody || Encoding.UTF8.GetByteCount(text) > maxBody))
        {
            errors.Add(Error("$.body", ConfigErrorCodes.OutOfRange, BodyMessage));
        }

        return errors.Count > 0
            ? throw new ManagementProblemException(ManagementErrors.ValidationFailed, errors)
            : text is null ? null : Encoding.UTF8.GetBytes(text);
    }

    /// <summary>
    /// Yol kuralı: 1–2 048 karakter; <c>/</c> ile başlar, <c>//</c> ile başlamaz; <c>#</c>, <c>\</c>, boşluk ya da denetim
    /// karakteri içermez. Sorgudan (<c>?</c>) önceki kısım kodlanmış ayırıcı (<c>%2F</c>, <c>%5C</c>; büyük/küçük harf
    /// duyarsız) içermez ve hiçbir segmenti <c>.</c> ya da <c>..</c> değildir; bu denetimde yalnız <c>%2e</c>/<c>%2E</c>
    /// kaçışı çözülür. Sorgudaki kaçışlar ve öteki yüzde kaçışları serbesttir.
    /// </summary>
    internal static bool IsValidPath(string path)
    {
        if (path.Length is 0 or > ManagementRequestLimits.TestRequestPathChars || path[0] != '/'
            || path.StartsWith("//", StringComparison.Ordinal)
            || path.Any(c => c is '#' or '\\' || char.IsWhiteSpace(c) || char.IsControl(c)))
        {
            return false;
        }

        var query = path.IndexOf('?', StringComparison.Ordinal);
        var segments = query < 0 ? path.AsSpan() : path.AsSpan(0, query);

        // Backend ya da arada bir vekil kodlanmış ayırıcıyı çözerse yol önek korumasının gördüğünden başka bir yere
        // gidebilir (t2-9).
        if (segments.Contains("%2F", StringComparison.OrdinalIgnoreCase)
            || segments.Contains("%5C", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        foreach (var range in segments.Split('/'))
        {
            if (IsDotSegment(segments[range]))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Hedef: erişim adresi + yol. Son URI'nin <see cref="Uri.AbsoluteUri"/>'si erişim adresinin normalleştirilmiş
    /// biçimine <c>/</c> eklenmiş önekle (ordinal) başlamıyorsa ya da URI kurulamıyorsa null (fail-closed). Yol tabanlı
    /// şablonda istek böylece başka bir ortamın yoluna gidemez.
    /// </summary>
    internal static Uri? Target(string accessUrl, string path)
    {
        var prefix = new Uri(accessUrl, UriKind.Absolute).AbsoluteUri.TrimEnd('/') + "/";
        return Uri.TryCreate(accessUrl + path, UriKind.Absolute, out var target)
            && target.AbsoluteUri.StartsWith(prefix, StringComparison.Ordinal) ? target : null;
    }

    // Yuva gönderim bitince, audit ve yanıttan önce bırakılır: yanıtı gören istemcinin sonraki isteği yuva bulur. Her
    // sonuçta (yanıt, ERR-809/810/811, beklenmeyen istisna) bırakılır.
    private async Task<TestResponse> SendInSlotAsync(string environment, TestRequest request, Uri target, byte[]? body)
    {
        try
        {
            return await sender.SendAsync(environment, request.Method, target, request.Headers ?? [], body);
        }
        finally
        {
            slots.Release();
        }
    }

    // Satır yalnız gönderimi denenen istekte yazılır; istemci bağlantıyı keserek atlatamasın diye yazma iptal edilmez.
    // details yöntem, sorgusuz yol ve sonuçtur (durum kodu ya da hata kodu); başlık, gövde ve sorgu yazılmaz.
    private async Task AuditAsync(HttpContext context, string environment, TestRequest request, string key, object result)
    {
        var query = request.Path.IndexOf('?', StringComparison.Ordinal);
        var details = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["method"] = request.Method,
            ["path"] = query < 0 ? request.Path : request.Path[..query],
            [key] = result,
        };
        await using var transaction = await store.BeginAsync(StoreAccess.Write, CancellationToken.None);
        await AuditLog.AppendAsync(transaction, context, TestRequestAction, DocumentKinds.Environment + "/" + environment,
            details, CancellationToken.None);
        await transaction.CommitAsync(CancellationToken.None);
    }

    // Segment yalnız '.' ve "%2e" birimlerinden oluşuyorsa ve birim sayısı 1 ya da 2 ise nokta segmentidir.
    private static bool IsDotSegment(ReadOnlySpan<char> segment)
    {
        var units = 0;
        for (; !segment.IsEmpty; units++)
        {
            var length = segment[0] == '.' ? 1 : segment.StartsWith("%2e", StringComparison.OrdinalIgnoreCase) ? 3 : 0;
            if (length == 0)
            {
                return false;
            }

            segment = segment[length..];
        }

        return units is 1 or 2;
    }

    private static ProblemError Error(string path, string code, string message) =>
        new() { Path = path, Code = code, Message = message };

    private static string Indexed(string format, int index) => string.Format(CultureInfo.InvariantCulture, format, index);

    private static TestRequestEndpoints Resolve(HttpContext context) =>
        context.RequestServices.GetRequiredService<TestRequestEndpoints>();
}
