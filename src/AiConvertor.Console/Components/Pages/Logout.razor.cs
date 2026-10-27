using AiConvertor.Console.Api;
using AiConvertor.Console.Session;
using Microsoft.AspNetCore.Components;

namespace AiConvertor.Console.Components.Pages;

/// <summary>
/// Çıkış (T-M8-07 Tasarım 6; K-037 (c)): antiforgery'li POST formudur (form adı <see cref="FormName"/>; düzenin çıkış
/// düğmesi de bu forma gönderir). <c>POST /v1/auth/logout</c> token'ı iptal eder; 2xx ve 401'de çerez silinir ve yanıt
/// 302 <c>/console/login</c>'dir. Öteki hatada oturum kalır ve <c>ProblemView</c> görünür. Oturumlu antiforgery'siz POST'u
/// çerçeve 400 ile reddeder; sayfa işlenmez ve <c>/v1</c> çağrılmaz. GET onay formunu gösterir. Oturumsuz istek (yöntem
/// fark etmez) oturum kapısında dönüş adressiz <c>/console/login</c>'e yönlenir: çıkış bir eylemdir, girişten sonra
/// buraya dönülmez (<see cref="NoLoginReturnAttribute"/>).
/// </summary>
[NoLoginReturn]
public partial class Logout
{
    /// <summary>Çıkış formunun adı (<c>_handler</c> değeri).</summary>
    internal const string FormName = "logout";

    private ApiResponse? Failure { get; set; }

    private async Task LogoutAsync()
    {
        try
        {
            var response = await Api.SendAsync(ApiMethod.Post, "/v1/auth/logout", null, Aborted);
            if (!response.IsSuccess)
            {
                Failure = response;
                return;
            }
        }
        catch (SessionExpiredException)
        {
            // 401: token zaten geçersizdir; istemci çerezi sildi.
        }

        Session.SignOut();
        throw new NavigationException(ConsoleSession.LoginPath);
    }
}
