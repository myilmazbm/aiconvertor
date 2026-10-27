using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AiConvertor.ControlPlane.Access;

/// <summary>
/// <c>Authorization: Bearer &lt;token&gt;</c> şeması. Başlık yoksa sonuç yoktur; birden çok başlık, başka şema, bozuk
/// biçim, bilinmeyen id, süresi dolmuş token ve yanlış secret aynı başarısızlıktır. 401 yanıtını yetkilendirme sonuç
/// işleyicisi yazar (<see cref="ManagementAuthorizationResultHandler"/>).
/// </summary>
internal sealed class TokenAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory loggerFactory,
    UrlEncoder encoder,
    TokenService tokens)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, loggerFactory, encoder)
{
    internal const string SchemeName = "Bearer";

    private const string BearerPrefix = "Bearer ";

    // Çerçeve bu mesajı Information logunda yazar; token'ı ve nedeni ayırt eden bilgiyi taşımaz.
    private const string FailureMessage = "The bearer token is not valid.";

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var values = Request.Headers.Authorization;
        if (values.Count == 0)
        {
            return AuthenticateResult.NoResult();
        }

        var value = values.Count == 1 ? values[0] : null;
        if (value is null || !value.StartsWith(BearerPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return AuthenticateResult.Fail(FailureMessage);
        }

        var principal = await tokens.AuthenticateAsync(
            value[BearerPrefix.Length..].TrimStart(' '), SchemeName, Context.RequestAborted);
        return principal is null
            ? AuthenticateResult.Fail(FailureMessage)
            : AuthenticateResult.Success(new AuthenticationTicket(principal, SchemeName));
    }
}
