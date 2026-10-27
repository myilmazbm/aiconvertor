using AiConvertor.Console.Components;
using AiConvertor.Console.Hosting;
using AiConvertor.Console.Session;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console;

/// <summary>Yönetim konsolunun hattı (K-037 (a); docs/konsol.md "Hat").</summary>
public static class ConsoleApplicationExtensions
{
    private static readonly PathString ConsolePrefix = new("/console");

    /// <summary>
    /// Konsolu kontrol düzleminin hattına bağlar; <c>UseControlPlane</c>'den sonra çağrılır (routing, kimlik doğrulama ve
    /// yetkilendirme kurulmuştur). Sırayla: <c>/console</c>, <c>/console/*</c> ve <c>/</c> isteklerine güvenlik başlıkları,
    /// dil ve kültür, HTML hata sayfası, 3xx gövde koruması (<see cref="RedirectBodyGuard"/>) ve oturum kapısı
    /// (<see cref="ConsoleSessionGate"/>: oturumsuz sayfa isteği uca, antiforgery'ye ve form okumasına ulaşmadan girişe
    /// yönlenir); antiforgery; <c>GET /</c> → 302 <c>/console</c>; <c>GET /console/assets/{name}</c>;
    /// Razor bileşenleri (yalnız statik SSR); <c>/console/{**path}</c> → 404 sayfası. Bilinmeyen <c>/console</c> yolunda
    /// GET ve POST Razor 404 sayfasını (<see cref="Components.Pages.NotFound"/>), öteki yöntemler en küçük 404 sayfasını
    /// alır. Konsol uçları ASP.NET düzeyinde anonimdir: oturumu konsol denetler, her <c>/v1</c> çağrısı API'nin
    /// fail-closed yetkilendirmesinden geçer.
    /// </summary>
    public static WebApplication UseManagementConsole(this WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);

        app.UseWhen(IsConsoleRequest, branch =>
        {
            branch.Use(ConsoleSecurityHeaders.InvokeAsync);
            branch.UseMiddleware<ConsoleCulture>();
            branch.UseMiddleware<ConsoleExceptionMiddleware>();
            branch.UseMiddleware<RedirectBodyGuard>();
            branch.UseMiddleware<ConsoleSessionGate>();
        });
        app.UseAntiforgery();

        app.MapGet("/", () => Results.Redirect("/console")).AllowAnonymous();
        app.MapGet("/console/assets/{name}", ConsoleAssets.ServeAsync).AllowAnonymous();
        app.MapRazorComponents<App>().AllowAnonymous();

        // Yöntemsiz ve düşük öncelikli: aynı yolda Razor sayfası (GET, POST) önce seçilir; öteki yöntemler 405 ucuna
        // (kimliksiz çağıranda problem JSON'lu 401) düşmez.
        app.Map("/console/{**path}", ConsoleExceptionMiddleware.NotFoundAsync).WithOrder(1).AllowAnonymous();
        return app;
    }

    /// <summary>
    /// Konsol isteği: yol tam olarak <c>/</c> ya da <c>/console</c> segmentiyle başlar (routing gibi harf duyarsız).
    /// </summary>
    internal static bool IsConsoleRequest(HttpContext context)
    {
        var path = context.Request.Path;
        return path.StartsWithSegments(ConsolePrefix, StringComparison.OrdinalIgnoreCase)
            || string.Equals(path.Value, "/", StringComparison.Ordinal);
    }
}
