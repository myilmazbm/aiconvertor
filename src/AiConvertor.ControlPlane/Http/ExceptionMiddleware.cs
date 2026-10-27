using AiConvertor.Api.Contracts.Errors;
using AiConvertor.Core.Errors;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Http;

/// <summary>
/// Hattın ikinci ve üçüncü adımı: istisnaları problem gövdesine çevirir, sonra <c>/v1</c> altındaki gövdesiz 404 ve 405
/// yanıtlarını problem gövdesine çevirir (405'te <c>Allow</c> korunur). <c>UseExceptionHandler</c> kullanılmaz: çerçeve
/// istisnayı mesajıyla loglar, mesaj ise secret içerebilir. Buradaki Error log yalnız istisna tipini ve korelasyon
/// kimliğini yazar; mesaj, yığın ve istek gövdesi yazılmaz.
/// </summary>
/// <remarks>
/// İstemci iptali ve sıfırlaması iç dinleyiciyle ortak kuralla ayıklanır (<see cref="ClientAbort.IsClientAbort"/>):
/// yanıt yazılmaz ve bağlantı kesilir; olay yalnız Debug düzeyinde <c>ManagementClientAborted</c> olarak loglanır.
/// Kuralın bilinçli kabulü burada da geçerlidir: yönetim uçlarında sunucu kaynaklı <see cref="IOException"/> beklenmez
/// (depo <c>SqliteException</c> fırlatır; URL'den çekim kendi G/Ç hatalarını problem gövdesine çevirir). Yine de
/// beklenmeyen bir sunucu kaynaklı <see cref="IOException"/>'da istemci boş bir 200 değil kesik bağlantı görür.
/// </remarks>
internal sealed partial class ExceptionMiddleware(RequestDelegate next, ILogger<ExceptionMiddleware> logger)
{
    public async Task InvokeAsync(HttpContext context)
    {
        try
        {
            await next(context);
            if (BodylessError(context) is { } error)
            {
                await ManagementProblems.WriteAsync(context, error);
            }
        }
        catch (Exception ex) when (ClientAbort.IsClientAbort(ex, context))
        {
            // İstemci isteği iptal etti ya da bağlantıyı sıfırladı (gövde okumasında IOException dahil): yazılacak yanıt
            // yoktur ve bu bir sunucu hatası değildir. Kimliksiz uçta da sınırsız Error log üretilmesin (K-023, K-025).
            // BadHttpRequestException bu kurala girmez; aşağıdaki dalda 400 ya da 413 olur.
            LogClientAborted(logger, ex.GetType().FullName, CorrelationMiddleware.GetOrCreate(context));

            // Kestrel sıfırlamayı henüz işlememiş olabilir (yarış). Normal dönülürse varsayılan 200 yanıt sonunu yazar ve
            // okunmamış gövdeyi boşaltmaya çalışır; sıfırlamadan sonra okuyucu "okuma sürüyor" durumunda kaldığı için
            // boşaltma Kestrel'in kendi Error kaydını üretir. Abort ikisini de engeller; kesik bağlantıda zararsızdır.
            context.Abort();
        }
        catch (Exception ex)
        {
            await HandleAsync(context, ex);
        }
    }

    private async Task HandleAsync(HttpContext context, Exception exception)
    {
        var response = context.Response;
        if (response.HasStarted)
        {
            // İkinci bir yanıt yazılamaz; istemci eksik yanıtı tam sanmasın diye bağlantı kesilir.
            LogUnhandled(logger, exception.GetType().FullName, CorrelationMiddleware.GetOrCreate(context));
            context.Abort();
            return;
        }

        // Uç, hatadan önce yazdığı başlıkları (ör. ETag) istemciye taşımasın.
        response.Clear();
        switch (exception)
        {
            case ManagementProblemException problem:
                await ManagementProblems.WriteAsync(context, problem.Error, problem.Errors, problem.RetryAfter);
                break;

            case BadHttpRequestException badRequest:
                await ManagementProblems.WriteAsync(context, badRequest.StatusCode == StatusCodes.Status413PayloadTooLarge
                    ? ManagementErrors.PayloadTooLarge
                    : ManagementErrors.InvalidRequest);
                break;

            default:
                LogUnhandled(logger, exception.GetType().FullName, CorrelationMiddleware.GetOrCreate(context));
                await ManagementProblems.WriteAsync(context, ManagementErrors.InternalError);
                break;
        }
    }

    // UseStatusCodePages ile aynı ölçüt: yanıt başlamamış, gövde uzunluğu ve içerik tipi yazılmamış.
    private static ErrorDefinition? BodylessError(HttpContext context)
    {
        var response = context.Response;
        if (response.HasStarted
            || response.ContentLength is not null
            || !string.IsNullOrEmpty(response.ContentType)
            || !CorrelationMiddleware.IsManagementPath(context.Request.Path))
        {
            return null;
        }

        return response.StatusCode switch
        {
            StatusCodes.Status404NotFound => ManagementErrors.NotFound,
            StatusCodes.Status405MethodNotAllowed => ManagementErrors.MethodNotAllowed,
            _ => null,
        };
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "Unhandled exception {ExceptionType}; correlation id {CorrelationId}.")]
    private static partial void LogUnhandled(ILogger logger, string? exceptionType, string correlationId);

    // Sınırlama yoktur: Debug varsayılan olarak kapalıdır ve açmak işletmecinin seçimidir.
    [LoggerMessage(EventId = 1, EventName = "ManagementClientAborted", Level = LogLevel.Debug,
        Message = "Request was ended by the client ({ExceptionType}); correlation id {CorrelationId}.")]
    private static partial void LogClientAborted(ILogger logger, string? exceptionType, string correlationId);
}
