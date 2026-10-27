using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Session;

/// <summary>
/// İsteğin konsol oturumu (T-M8-07 Tasarım 3; K-037 (c)). Bilet <c>aic_console</c> çerezindedir: Data Protection
/// korumalı (amaç <see cref="ProtectionPurpose"/>), HttpOnly, SameSite=Strict, Path <c>/console</c>, HTTPS isteğinde
/// Secure, Expires yok. Çözülemeyen, bozuk ya da süresi geçmiş (<see cref="TimeProvider"/>) bilet oturumsuzdur.
/// </summary>
/// <remarks>
/// Kapsam başına tek örnektir; çerezi isteğin ilk okumasında bir kez çözer. Token yalnız <c>/v1</c> isteğinin
/// <c>Authorization</c> başlığına yazılır: sayfaya, loga ve başka çereze yazılmaz. Anahtar halkası bellektedir; CP
/// yeniden başlayınca bilet çözülemez ve yeniden giriş gerekir (K-006).
/// </remarks>
internal sealed class ConsoleSession(
    IHttpContextAccessor accessor, IDataProtectionProvider dataProtection, TimeProvider time)
{
    /// <summary>Oturum çerezinin adı.</summary>
    internal const string CookieName = "aic_console";

    /// <summary>Oturum çerezinin yolu.</summary>
    internal const string CookiePath = "/console";

    /// <summary>Biletin Data Protection amacı.</summary>
    internal const string ProtectionPurpose = "AiConvertor.Console.Session.v1";

    /// <summary>Giriş sayfası.</summary>
    internal const string LoginPath = "/console/login";

    /// <summary>Giriş sayfasının dönüş adresi parametresi.</summary>
    internal const string ReturnParameter = "return";

    private readonly IDataProtector _protector = dataProtection.CreateProtector(ProtectionPurpose);
    private bool _read;
    private SessionTicket? _current;

    /// <summary>İsteğin geçerli bileti; oturum yoksa null.</summary>
    internal SessionTicket? Current
    {
        get
        {
            if (!_read)
            {
                _current = SessionTicket.Unprotect(Context.Request.Cookies[CookieName], _protector, time.GetUtcNow());
                _read = true;
            }

            return _current;
        }
    }

    /// <summary>Bileti çereze yazar; isteğin geri kalanında <see cref="Current"/> odur.</summary>
    internal void SignIn(SessionTicket ticket)
    {
        ArgumentNullException.ThrowIfNull(ticket);
        var context = Context;
        context.Response.Cookies.Append(CookieName, ticket.Protect(_protector), CookieOptions(context));
        _current = ticket;
        _read = true;
    }

    /// <summary>
    /// Oturumu kapatır: istek bir oturum çerezi taşıyorsa ya da bu istekte giriş yapıldıysa çerez silinir. Token'ı iptal
    /// etmez (iptal <c>POST /v1/auth/logout</c>'tur).
    /// </summary>
    internal void SignOut()
    {
        var context = Context;
        if (_current is not null || context.Request.Cookies.ContainsKey(CookieName))
        {
            context.Response.Cookies.Delete(CookieName, CookieOptions(context));
        }

        _current = null;
        _read = true;
    }

    /// <summary>
    /// Oturumu kapatır ve giriş sayfasına yönlendirmeyi döndürür (çağıran fırlatır): oturumsuz sayfa isteği ve
    /// <c>/v1</c>'in 401'i (T-M8-07 Tasarım 4). <paramref name="returnHere"/> true ise dönüş adresi isteğin yolu ve
    /// sorgusudur (<see cref="LoginLocation"/>).
    /// </summary>
    internal SessionExpiredException Expire(bool returnHere = true)
    {
        SignOut();
        return new SessionExpiredException(returnHere ? LoginLocation(Context.Request) : LoginPath);
    }

    /// <summary>
    /// Girişe yönlendirme adresi: dönüş adresi güvenli değilse ya da <see cref="ReturnUrl.Default"/> ise
    /// <see cref="LoginPath"/>, öteki durumda <c>/console/login?return=&lt;kaçışlı yol ve sorgu&gt;</c>.
    /// </summary>
    internal static string LoginLocation(HttpRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var target = ReturnUrl.Sanitize(
            (request.PathBase + request.Path).ToUriComponent() + request.QueryString.ToUriComponent());
        return string.Equals(target, ReturnUrl.Default, StringComparison.Ordinal)
            ? LoginPath
            : LoginPath + "?" + ReturnParameter + "=" + Uri.EscapeDataString(target);
    }

    // Konsol yalnız statik SSR'dır: oturum her zaman bir istek içinde okunur.
    private HttpContext Context =>
        accessor.HttpContext ?? throw new InvalidOperationException("The console session needs an HTTP request.");

    private static CookieOptions CookieOptions(HttpContext context) => new()
    {
        Path = CookiePath,
        HttpOnly = true,
        SameSite = SameSiteMode.Strict,
        Secure = context.Request.IsHttps,
    };
}

/// <summary>
/// Oturum yok ya da <c>/v1</c> oturum token'ını reddetti (401): statik SSR bu istisnayı <see cref="NavigationException"/>
/// olarak giriş sayfasına 302 yönlendirmesine çevirir. Sayfa ya da alt bileşen, istisnayı yakalamazsa yönlendirme kendiliğinden
/// olur; çıkış sayfası 401'i yok saymak için yakalar.
/// </summary>
internal sealed class SessionExpiredException(string location) : NavigationException(location);
