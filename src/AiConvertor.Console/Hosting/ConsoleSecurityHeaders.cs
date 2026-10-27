using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Hosting;

/// <summary>
/// Konsolun güvenlik başlıkları (K-037 (e)): her <c>/console</c> ve <c>/</c> yanıtı, hata sayfaları ve yönlendirmeler dahil,
/// bu altı başlığı bu değerlerle taşır. Değerler yanıt başlarken yazılır: çerçevenin sonradan yazdığı değerler (ör.
/// antiforgery'nin <c>Cache-Control</c> ve <c>X-Frame-Options</c>'ı) bunları değiştirmez.
/// </summary>
internal static class ConsoleSecurityHeaders
{
    /// <summary>
    /// <c>form-action</c>, <c>frame-ancestors</c> ve <c>base-uri</c> <c>default-src</c>'ye geri düşmez; bu yüzden açıkça
    /// yazılır. Betik kaynağı yoktur.
    /// </summary>
    internal const string ContentSecurityPolicy =
        "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

    internal const string ContentTypeOptions = "nosniff";
    internal const string FrameOptions = "DENY";
    internal const string ReferrerPolicy = "no-referrer";
    internal const string CrossOriginOpenerPolicy = "same-origin";
    internal const string CacheControl = "no-store";

    private static readonly Func<object, Task> Apply = state =>
    {
        var headers = ((HttpResponse)state).Headers;
        headers.ContentSecurityPolicy = ContentSecurityPolicy;
        headers.XContentTypeOptions = ContentTypeOptions;
        headers.XFrameOptions = FrameOptions;
        headers["Referrer-Policy"] = ReferrerPolicy;
        headers["Cross-Origin-Opener-Policy"] = CrossOriginOpenerPolicy;
        headers.CacheControl = CacheControl;
        return Task.CompletedTask;
    };

    /// <summary>Konsol dalının ilk adımı: başlıkları yanıt başlarken yazdırır.</summary>
    internal static Task InvokeAsync(HttpContext context, RequestDelegate next)
    {
        context.Response.OnStarting(Apply, context.Response);
        return next(context);
    }
}
