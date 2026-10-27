using AiConvertor.Api.Contracts.Auth;
using AiConvertor.Console.Api;
using AiConvertor.Console.Session;
using AiConvertor.Console.Text;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Components.Pages;

/// <summary>
/// Giriş sayfası (T-M8-07 Tasarım 5; K-037 (c), (d)). Oturum istemez (<c>ConsolePage</c> izin listesi).
/// <list type="bullet">
/// <item>Boş alanda konsol mesajı görünür ve <c>/v1</c> çağrılmaz.</item>
/// <item><c>POST /v1/auth/login</c> aktarım anahtarıyla ve tarayıcı bağlantısının iki adresiyle gider
/// (<see cref="ManagementApiClient.LoginAsync"/>).</item>
/// <item>200: bilet çereze yazılır ve yanıt 302 güvenli dönüş adresidir (<see cref="ReturnUrl"/>). 401:
/// <c>login.failed</c>. 429: <c>login.locked</c> ve <c>Retry-After</c> saniyesi. Öteki: <c>ProblemView</c>.</item>
/// <item>Parola sayfaya geri yazılmaz; kullanıcı adı yazılır.</item>
/// </list>
/// </summary>
public partial class Login
{
    /// <summary>Statik SSR'da isteğin bağlamı.</summary>
    [CascadingParameter]
    public HttpContext? HttpContext { get; set; }

    [Inject]
    private ManagementApiClient Api { get; set; } = default!;

    [Inject]
    private ConsoleSession Session { get; set; } = default!;

    [SupplyParameterFromQuery(Name = ConsoleSession.ReturnParameter)]
    private string? Return { get; set; }

    [SupplyParameterFromForm(Name = "username", FormName = "login")]
    private string? Username { get; set; }

    [SupplyParameterFromForm(Name = "password", FormName = "login")]
    private string? Password { get; set; }

    private string? Message { get; set; }

    private string? RetryAfter { get; set; }

    private ApiResponse? Failure { get; set; }

    private async Task SubmitAsync()
    {
        var password = Password;
        Password = null;
        if (string.IsNullOrWhiteSpace(Username) || string.IsNullOrEmpty(password))
        {
            Message = T["login.empty"];
            return;
        }

        var context = HttpContext ?? throw new InvalidOperationException("The console renders only with static SSR.");
        var connection = context.Connection;
        var response = await Api.LoginAsync(new LoginRequest { Username = Username, Password = password },
            connection.RemoteIpAddress, connection.LocalIpAddress, context.RequestAborted);
        switch (response.Status)
        {
            case StatusCodes.Status200OK when response.Value is { } token:
                Session.SignIn(new SessionTicket(token.Token, token.TokenId, Username, token.Role, token.ExpiresAt));
                throw new NavigationException(ReturnUrl.Sanitize(Return));
            case StatusCodes.Status401Unauthorized:
                Message = T["login.failed"];
                break;
            case StatusCodes.Status429TooManyRequests:
                Message = T["login.locked"];
                RetryAfter = response.RetryAfter is { } seconds ? ConsoleFormat.Number(seconds) : null;
                break;
            default:
                Failure = response;
                break;
        }
    }
}
