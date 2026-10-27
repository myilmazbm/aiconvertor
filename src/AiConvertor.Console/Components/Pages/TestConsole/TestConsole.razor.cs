using System.Text;
using System.Text.Json;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Common;
using AiConvertor.Api.Contracts.Environments;
using AiConvertor.Api.Contracts.TestConsole;
using AiConvertor.Console.Api;
using AiConvertor.Console.Components.Shared;
using AiConvertor.Console.Text;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Components.Pages.TestConsole;

/// <summary>
/// Ortamın test konsolu (T-M8-11 Tasarım 2; FR-11.4 çekirdeği, K-037 (h)): istek formu, yanıt görünümü ve
/// <see cref="TracingPanel"/>. İsteği kontrol düzlemi ortamın erişim adresine gönderir (<c>POST …/test-requests</c>).
/// <list type="bullet">
/// <item>Form (<c>test-request</c>): metot (<c>method</c>; serbest metin, yaygın metotlar öneri listesindedir), yol
/// (<c>path</c>), başlıklar (<c>headers</c>; satır başına <c>Ad: değer</c>), gövde (<c>body</c>; boşsa gönderilmez),
/// "izlemeyi başlat" kutusu (<c>start_tracing</c>) ve isteğe bağlı proxy (<c>tracing_proxy_id</c>).</item>
/// <item>Başlıklar: boş satır atlanır; ad ve değer kenar boşluklarından arındırılır. İki noktasız satır ya da 32'den
/// fazla başlık satırı konsol mesajı verir ve <c>/v1</c> çağrılmaz. Ayrıştırma ilk hatada durur
/// (<see cref="ParseHeaders"/>).</item>
/// <item>Sunucunun uzunluk kuralını aşan alan (<see cref="WithinLimits"/>) <c>test.field_limit</c> verir; izleme
/// başlatılmaz ve <c>/v1</c> çağrılmaz (T-M8-DZ-11 Tasarım 4). Kaçışla 1 MiB'ı aşan gövde yerel 413'tür; kutu
/// işaretliyse izleme bu durumda başlamış olabilir.</item>
/// <item>Kutu işaretliyse önce <c>PUT …/tracing</c> (seçilen proxy), sonra <c>POST …/test-requests</c>; PUT
/// başarısızsa istek gönderilmez. İzleme Worker'lara eşzamansız ulaşır; ilk istek izsiz kalabilir
/// (<c>test.tracing_note</c>).</item>
/// <item>200: durum, süre, URL, yanıt başlıkları, gövde (kodlanmış metin; <c>base64</c> gövdede
/// <c>test.binary_body</c> ve bayt sayısı), kesilme notu ve iz bağlantısı. Öteki yanıt hata görünümüdür (ERR-808 …
/// ERR-812 kendi başlıklarıyla; ERR-809 loopback notunu taşır).</item>
/// </list>
/// </summary>
/// <remarks>
/// Form sayfa okunurken de render edilir: statik SSR gönderilen formu ilk render'dan sonra arar. Başlık değerleri ve
/// gövde secret taşıyabilir; sayfa onları yalnız bu yanıtın formuna geri yazar, loga yazmaz.
/// </remarks>
public partial class TestConsole
{
    private const string RequestForm = "test-request";
    private const string Checked = "true";

    /// <summary>Metot alanının öneri listesi.</summary>
    internal static readonly IReadOnlyList<string> CommonMethods =
        ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

    /// <summary>Ortamın adı (yol parametresi).</summary>
    [Parameter]
    public string EnvironmentName { get; set; } = "";

    [Inject]
    private NavigationManager Navigation { get; set; } = default!;

    [SupplyParameterFromForm(Name = "method", FormName = RequestForm)]
    private string? PostedMethod { get; set; }

    [SupplyParameterFromForm(Name = "path", FormName = RequestForm)]
    private string? PostedPath { get; set; }

    [SupplyParameterFromForm(Name = "headers", FormName = RequestForm)]
    private string? PostedHeaders { get; set; }

    [SupplyParameterFromForm(Name = "body", FormName = RequestForm)]
    private string? PostedBody { get; set; }

    [SupplyParameterFromForm(Name = "start_tracing", FormName = RequestForm)]
    private string? PostedStartTracing { get; set; }

    [SupplyParameterFromForm(Name = "tracing_proxy_id", FormName = RequestForm)]
    private string? PostedTracingProxy { get; set; }

    private bool Valid { get; set; }

    private IReadOnlyList<string> ProxyIds { get; set; } = [];

    private ApiResponse? ProxyFailure { get; set; }

    private ApiResponse? Failure { get; set; }

    private string? Message { get; set; }

    private TracingStatus? Started { get; set; }

    private TestResponse? Result { get; set; }

    // Formun değerleri: GET'te varsayılanlar, gönderimde formdan gelenler.
    private string Method { get; set; } = "GET";

    private string RequestPath { get; set; } = "/";

    private string Headers { get; set; } = "";

    private string RequestBody { get; set; } = "";

    private bool StartTracing { get; set; }

    private string TracingProxy { get; set; } = "";

    /// <summary>
    /// Başlık metnini baştan sona, satır satır ayrıştırır: satır <c>\n</c>'de biter (sondaki <c>\r</c> atılır); yalnız
    /// boşluk ve sekme taşıyan satır atlanır. Öteki satır ilk <c>:</c>'den bölünür; ad ve değer boşluk ve sekmelerden
    /// arındırılır. Metin bölünmez; dize yalnız eklenen başlığın adı ve değeri için üretilir. Bu yüzden ayırma metnin
    /// boyuyla değil başlık sayısıyla orantılıdır (T-M8-DZ-06).
    /// </summary>
    /// <returns>
    /// Başlıklar; ilk iki noktasız satırda ya da <see cref="ManagementRequestLimits.TestRequestHeaders"/>'tan sonraki
    /// ilk başlıkta null. Ayrıştırma bu noktada durur: sınırı aşan başlıktan sonraki iki noktasız satır artık okunmaz.
    /// <paramref name="invalidLine"/> iki noktasız satırın numarasıdır (1'den başlar; boş satırlar sayılır); sayı
    /// aşımında ve başarıda 0.
    /// </returns>
    internal static IReadOnlyList<TestHeader>? ParseHeaders(string? text, out int invalidLine)
    {
        invalidLine = 0;
        var headers = new List<TestHeader>();
        var rest = (text ?? "").AsSpan();
        for (var number = 1; ; number++)
        {
            var end = rest.IndexOf('\n');
            var line = (end < 0 ? rest : rest[..end]).TrimEnd('\r');
            if (!line.Trim(" \t").IsEmpty)
            {
                var colon = line.IndexOf(':');
                if (colon < 0)
                {
                    invalidLine = number;
                    return null;
                }

                if (headers.Count == ManagementRequestLimits.TestRequestHeaders)
                {
                    return null;
                }

                headers.Add(new TestHeader
                {
                    Name = line[..colon].Trim(" \t").ToString(),
                    Value = line[(colon + 1)..].Trim(" \t").ToString(),
                });
            }

            if (end < 0)
            {
                return headers;
            }

            rest = rest[(end + 1)..];
        }
    }

    /// <summary>
    /// Alanlar sunucunun uzunluk kurallarına (<see cref="ManagementRequestLimits"/>; 8M4-4) uyar (T-M8-DZ-11 Tasarım 4):
    /// metot, yol, her başlığın adı ve değeri karakterle; gövde UTF-8 baytla. Sunucu bu sınırların üstündeki isteği kesin
    /// reddeder. Biçim kuralları sunucudadır.
    /// </summary>
    internal static bool WithinLimits(string method, string path, IReadOnlyList<TestHeader> headers, string body)
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(headers);
        ArgumentNullException.ThrowIfNull(body);
        if (method.Length > ManagementRequestLimits.TestRequestMethodChars
            || path.Length > ManagementRequestLimits.TestRequestPathChars)
        {
            return false;
        }

        foreach (var header in headers)
        {
            if (header.Name.Length > ManagementRequestLimits.TestRequestHeaderNameChars
                || header.Value.Length > ManagementRequestLimits.TestRequestHeaderValueChars)
            {
                return false;
            }
        }

        // Karakter sayısı bayt sayısının alt sınırıdır: sınırın çok üstündeki metin kodlanmadan reddedilir.
        const int maxBody = ManagementRequestLimits.TestRequestBodyBytes;
        return body.Length <= maxBody && Encoding.UTF8.GetByteCount(body) <= maxBody;
    }

    /// <summary>Dolgulu base64 metninin çözülmüş bayt sayısı (ör. <c>AAEC</c> → 3, <c>AAE=</c> → 2).</summary>
    internal static long Base64Bytes(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var padding = value.EndsWith("==", StringComparison.Ordinal) ? 2 : value.EndsWith('=') ? 1 : 0;
        return Math.Max(0L, (long)value.Length / 4 * 3 - padding);
    }

    protected override async Task OnInitializedAsync()
    {
        Valid = JsonEditor.IsPathSegment(EnvironmentName);
        if (!Valid)
        {
            Navigation.NotFound();
            return;
        }

        var response = await Api.GetAsync("/v1/proxies", ManagementJsonContext.Client.ResourceListProxySummary,
            Aborted);
        if (response.Value is { } list)
        {
            ProxyIds = [.. list.Items.Select(proxy => proxy.Id)];
        }
        else
        {
            ProxyFailure = response;
        }
    }

    private async Task SendAsync()
    {
        Method = PostedMethod ?? "";
        RequestPath = PostedPath ?? "";
        Headers = PostedHeaders ?? "";
        RequestBody = PostedBody ?? "";
        StartTracing = string.Equals(PostedStartTracing, Checked, StringComparison.Ordinal);
        TracingProxy = PostedTracingProxy ?? "";

        if (ParseHeaders(Headers, out var invalidLine) is not { } headers)
        {
            Message = invalidLine > 0
                ? T["test.header_invalid"] + " " + ConsoleFormat.Number(invalidLine)
                : T["test.header_count"];
            return;
        }

        // İzleme başlamadan: sunucunun kesin reddedeceği istek için izleme oturumu açılmaz.
        if (!WithinLimits(Method, RequestPath, headers, RequestBody))
        {
            Message = T["test.field_limit"];
            return;
        }

        if (StartTracing && !await StartTracingAsync())
        {
            return;
        }

        // Biçim kuralları (token, denetim karakteri, yasak başlık) sunucudadır (422 ERR-602). Kaçışla gövde sınırını aşan
        // istek yerel 413'tür (RequestBodyLimit.TestRequest).
        var request = new TestRequest
        {
            Method = Method,
            Path = RequestPath,
            Headers = headers.Count > 0 ? headers : null,
            Body = RequestBody.Length > 0 ? RequestBody : null,
        };
        var response = await Api.SendJsonAsync(ApiMethod.Post,
            ApiPath.Format("/v1/environments/{0}/test-requests", EnvironmentName), request,
            ManagementJsonContext.Default.TestRequest, null, RequestBodyLimit.TestRequest, Aborted);
        if (response.Status != StatusCodes.Status200OK)
        {
            Failure = response;
            return;
        }

        Result = JsonSerializer.Deserialize(response.Body, ManagementJsonContext.Client.TestResponse)
            ?? throw new JsonException("The test response has no body.");
    }

    // İzleme istenip başlatılamadıysa (ör. 422 unknown_proxy) istek gönderilmez: kullanıcı izli bir istek bekliyordu.
    private async Task<bool> StartTracingAsync()
    {
        var response = await Api.SendJsonAsync(ApiMethod.Put,
            ApiPath.Format("/v1/environments/{0}/tracing", EnvironmentName),
            new TracingRequest { ProxyId = TracingProxy.Length > 0 ? TracingProxy : null },
            ManagementJsonContext.Default.TracingRequest, null, Aborted);
        if (!response.IsSuccess)
        {
            Failure = response;
            return false;
        }

        Started = JsonSerializer.Deserialize(response.Body, ManagementJsonContext.Client.TracingStatus)
            ?? throw new JsonException("The tracing response has no body.");
        return true;
    }

    private bool IsTracingProxy(string id) => string.Equals(id, TracingProxy, StringComparison.Ordinal);

    private string? TraceLink(string traceId) => JsonEditor.IsPathSegment(traceId)
        ? ApiPath.Format("/console/environments/{0}/traces/{1}", EnvironmentName, traceId)
        : null;

    private static bool IsBinary(TestResponse response) =>
        string.Equals(response.BodyEncoding, TestBodyEncodings.Base64, StringComparison.Ordinal);
}
