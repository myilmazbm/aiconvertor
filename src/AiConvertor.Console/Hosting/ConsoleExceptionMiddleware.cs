using System.Text.Encodings.Web;
using AiConvertor.Console.Text;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AiConvertor.Console.Hosting;

/// <summary>
/// Konsol dalının hata ara katmanı (K-037; docs/konsol.md "Hata sayfaları"): konsol yolundaki istisna kontrol düzleminin
/// problem JSON'una ulaşmaz, en küçük HTML sayfasına çevrilir. <see cref="InvalidDataException"/> (ör. form değeri
/// sınırı) 400, <see cref="BadHttpRequestException"/> kendi durum kodu (413 dahil), öteki istisnalar 500'dür. Sayfa
/// metni katalogdandır (<c>error.page.&lt;durum&gt;</c>) ve korelasyon kimliğini gösterir. Aynı sayfa
/// <c>/console/{**path}</c> ucunun 404'üdür (<see cref="NotFoundAsync"/>) ve gövdesiz 4xx/5xx yanıtlarına (ör. çerçevenin
/// antiforgery reddi, bilinmeyen varlık) yazılır.
/// </summary>
/// <remarks>
/// Error log (<c>ConsoleUnhandledException</c>) yalnız 500'de yazılır ve yalnız istisna tipini ve korelasyon kimliğini
/// taşır; mesaj, yığın ve istek gövdesi secret içerebilir. İstemci iptali ve sıfırlaması yakalanmaz: kontrol düzleminin
/// hata ara katmanı onu ortak kuralla (Debug log, kesik bağlantı) işler. Yanıt başladıysa ikinci yanıt yazılmaz; bağlantı
/// kesilir.
/// </remarks>
internal sealed partial class ConsoleExceptionMiddleware(RequestDelegate next, ILogger<ConsoleExceptionMiddleware> logger)
{
    /// <summary>Hata sayfası metinlerinin anahtar öneki.</summary>
    internal const string PageTextPrefix = "error.page.";

    /// <summary>Kontrol düzleminin korelasyon başlığı; konsol kimliği buradan okur, yoksa üretir.</summary>
    internal const string CorrelationHeader = "X-Correlation-ID";

    /// <summary>Kendi metni olan durum kodları; öteki 4xx 400'ün, 5xx 500'ün metnini kullanır.</summary>
    internal static readonly IReadOnlyList<int> PageStatuses =
    [
        StatusCodes.Status400BadRequest, StatusCodes.Status404NotFound, StatusCodes.Status413PayloadTooLarge,
        StatusCodes.Status500InternalServerError,
    ];

    public async Task InvokeAsync(HttpContext context)
    {
        try
        {
            await next(context);
        }
        catch (Exception exception) when (!IsClientAbort(exception, context))
        {
            await HandleAsync(context, exception);
            return;
        }

        // Gövdesiz hata yanıtı (ör. çerçevenin antiforgery reddi: 400) boş sayfa olarak kalmaz.
        var response = context.Response;
        if (!response.HasStarted && response.StatusCode >= StatusCodes.Status400BadRequest)
        {
            await WritePageAsync(context, response.StatusCode, CorrelationId(context));
        }
    }

    /// <summary>İstisnanın durum kodu.</summary>
    internal static int StatusCode(Exception exception) => exception switch
    {
        BadHttpRequestException badRequest => badRequest.StatusCode,
        InvalidDataException => StatusCodes.Status400BadRequest,
        _ => StatusCodes.Status500InternalServerError,
    };

    /// <summary>Durum kodunun sayfa metni anahtarı.</summary>
    internal static string PageTextKey(int status) => PageTextPrefix + status switch
    {
        StatusCodes.Status404NotFound => "404",
        StatusCodes.Status413PayloadTooLarge => "413",
        >= StatusCodes.Status500InternalServerError => "500",
        _ => "400",
    };

    /// <summary>En küçük hata sayfası; metinler HTML kodlanır, betik ve satır içi stil yoktur.</summary>
    internal static string Page(ConsoleText text, HtmlEncoder encoder, int status, string correlationId) =>
        "<!DOCTYPE html><html lang=\"" + text.Culture + "\"><head><meta charset=\"utf-8\">"
        + "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>"
        + encoder.Encode(text["error.title"]) + "</title><link rel=\"stylesheet\" href=\""
        + ConsoleAssets.StylesheetPath + "\"></head><body><main class=\"error\"><h1>"
        + encoder.Encode(text[PageTextKey(status)]) + "</h1><p>" + encoder.Encode(text["error.correlation"])
        + " <code>" + encoder.Encode(correlationId) + "</code></p><p><a href=\"/console\">"
        + encoder.Encode(text["error.home"]) + "</a></p></main></body></html>";

    /// <summary>
    /// <c>/console/{**path}</c> ucu: Razor sayfalarının yöntemleri (GET, POST) dışındaki istekler 404 sayfası alır;
    /// istek çerçevenin 405 ucuna ve kontrol düzleminin problem JSON'una düşmez.
    /// </summary>
    internal static Task NotFoundAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return WritePageAsync(context, StatusCodes.Status404NotFound, CorrelationId(context));
    }

    // Kontrol düzleminin ClientAbort kuralının aynısı (ControlPlane'e başvurulmaz): kötü ya da sınırı aşan gövde istemci
    // iptali değildir.
    private static bool IsClientAbort(Exception exception, HttpContext context) => exception switch
    {
        BadHttpRequestException => false,
        IOException => true,
        ConnectionAbortedException => true,
        OperationCanceledException => context.RequestAborted.IsCancellationRequested,
        _ => false,
    };

    private static string CorrelationId(HttpContext context)
    {
        var id = context.Response.Headers[CorrelationHeader].ToString();
        return id.Length > 0 ? id : Guid.NewGuid().ToString("N");
    }

    private static Task WritePageAsync(HttpContext context, int status, string correlationId)
    {
        // Uç, hatadan önce yazdığı başlıkları istemciye taşımasın; güvenlik başlıklarının geri çağrısı silinmez.
        var response = context.Response;
        response.Clear();
        response.Headers[CorrelationHeader] = correlationId;
        response.StatusCode = status;
        response.ContentType = "text/html; charset=utf-8";
        var services = context.RequestServices;
        var page = Page(services.GetRequiredService<ConsoleText>(), services.GetRequiredService<HtmlEncoder>(), status,
            correlationId);
        return response.WriteAsync(page, context.RequestAborted);
    }

    private Task HandleAsync(HttpContext context, Exception exception)
    {
        var correlationId = CorrelationId(context);
        var status = StatusCode(exception);
        var started = context.Response.HasStarted;
        if (status >= StatusCodes.Status500InternalServerError || started)
        {
            LogUnhandled(logger, exception.GetType().FullName, correlationId);
        }

        if (started)
        {
            // İkinci bir yanıt yazılamaz; istemci eksik yanıtı tam sanmasın diye bağlantı kesilir.
            context.Abort();
            return Task.CompletedTask;
        }

        return WritePageAsync(context, status, correlationId);
    }

    [LoggerMessage(EventId = 1, EventName = "ConsoleUnhandledException", Level = LogLevel.Error,
        Message = "Unhandled console exception {ExceptionType}; correlation id {CorrelationId}.")]
    private static partial void LogUnhandled(ILogger logger, string? exceptionType, string correlationId);
}
