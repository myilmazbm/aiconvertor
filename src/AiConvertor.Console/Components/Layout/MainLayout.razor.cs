using AiConvertor.Console.Components.Pages;
using AiConvertor.Console.Hosting;
using AiConvertor.Console.Session;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Components.Layout;

/// <summary>
/// Konsolun düzeni: atlama bağlantısı, ürün adı, oturum varsa kullanıcı adı, parola bağlantısı ve çıkış düğmesi, iki dil
/// bağlantısı ve gezinme. Dil bağlantıları aynı sayfaya <c>?lang=tr</c> ya da <c>?lang=en</c> ekler; kültür ara katmanı
/// çerezi yazar ve parametresiz adrese döner. Çıkış düğmesi antiforgery'li bir POST formudur ve çıkış sayfasının formuna
/// gönderir (T-M8-07 Tasarım 6). Düzen oturum istemez: oturumu sayfa denetler (<c>ConsolePage</c>).
/// </summary>
public partial class MainLayout
{
    /// <summary>Statik SSR'da isteğin bağlamı.</summary>
    [CascadingParameter]
    public HttpContext? HttpContext { get; set; }

    [Inject]
    private ConsoleSession Session { get; set; } = default!;

    private static string LogoutForm => Logout.FormName;

    private string? User => Session.Current?.User;

    // Konsol yalnız statik SSR'dır: bağlam her zaman vardır.
    private string LanguageLink(string language) => ConsoleCulture.LanguageLink(
        (HttpContext ?? throw new InvalidOperationException("The console renders only with static SSR.")).Request,
        language);
}
