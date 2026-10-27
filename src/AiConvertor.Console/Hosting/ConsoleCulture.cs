using System.Globalization;
using AiConvertor.Console.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using StringWithQualityHeaderValue = Microsoft.Net.Http.Headers.StringWithQualityHeaderValue;

namespace AiConvertor.Console.Hosting;

/// <summary>
/// Konsolun dil ve kültür ara katmanı (FR-20.7; K-037 (f)). Dil seçimi: geçerli <c>?lang=tr|en</c> (GET ve HEAD'de çerez
/// yazar ve parametresiz adrese 302 döner) &gt; <c>aic_lang</c> çerezi &gt; <c>Accept-Language</c> (q sırasıyla birincil
/// etiketi <c>tr</c> ya da <c>en</c> olan ilk öğe) &gt; <c>en</c>. Geçersiz değer yok sayılır. İstek süresince
/// <see cref="CultureInfo.CurrentCulture"/> ve <see cref="CultureInfo.CurrentUICulture"/> değişmez kültürdür; sayı ve
/// tarih yazımı dilden bağımsızdır. İstek sonunda önceki kültürler geri konur.
/// </summary>
internal sealed class ConsoleCulture(RequestDelegate next)
{
    /// <summary>Dil parametresinin adı.</summary>
    internal const string QueryName = "lang";

    /// <summary>Dil çerezinin adı; Path <c>/console</c>, SameSite Strict, HttpOnly, 365 gün, HTTPS'te Secure.</summary>
    internal const string CookieName = "aic_lang";

    /// <summary>Dil çerezinin yolu.</summary>
    internal const string CookiePath = "/console";

    private static readonly TimeSpan CookieLifetime = TimeSpan.FromDays(365);

    public async Task InvokeAsync(HttpContext context)
    {
        var request = context.Request;
        var query = Supported(request.Query[QueryName]);
        if (query is not null && (HttpMethods.IsGet(request.Method) || HttpMethods.IsHead(request.Method)))
        {
            context.Response.Cookies.Append(CookieName, query, new CookieOptions
            {
                Path = CookiePath,
                SameSite = SameSiteMode.Strict,
                HttpOnly = true,
                Secure = request.IsHttps,
                MaxAge = CookieLifetime,
            });
            context.Response.Redirect(WithoutLanguage(request));
            return;
        }

        var language = query ?? Select(request.Cookies[CookieName], request.Headers.AcceptLanguage);
        context.RequestServices.GetRequiredService<ConsoleText>().Select(language);

        var culture = CultureInfo.CurrentCulture;
        var uiCulture = CultureInfo.CurrentUICulture;
        CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
        CultureInfo.CurrentUICulture = CultureInfo.InvariantCulture;
        try
        {
            await next(context);
        }
        finally
        {
            CultureInfo.CurrentCulture = culture;
            CultureInfo.CurrentUICulture = uiCulture;
        }
    }

    /// <summary>
    /// Çerez ve <c>Accept-Language</c>'a göre dil; ikisi de dil seçmezse <see cref="ConsoleText.DefaultCulture"/>.
    /// </summary>
    internal static string Select(string? cookie, StringValues acceptLanguage) =>
        Supported(cookie) ?? FromAcceptLanguage(acceptLanguage) ?? ConsoleText.DefaultCulture;

    /// <summary>
    /// <c>Accept-Language</c>'ın q değeri en yüksek (eşitlikte ilk yazılan) ve birincil etiketi <c>tr</c> ya da <c>en</c>
    /// olan öğesi; q=0 öğeler ve ayrıştırılamayan öğeler atlanır. Yoksa null.
    /// </summary>
    internal static string? FromAcceptLanguage(StringValues values)
    {
        if (!StringWithQualityHeaderValue.TryParseList(values, out var items))
        {
            return null;
        }

        // OrderByDescending kararlıdır: eşit q'da başlıktaki sıra korunur.
        foreach (var item in items.OrderByDescending(i => i.Quality ?? 1))
        {
            if (item.Quality is not 0 && PrimaryTag(item.Value) is { } language)
            {
                return language;
            }
        }

        return null;
    }

    /// <summary>
    /// Aynı sayfanın dil bağlantısı: yol ve <c>lang</c> dışındaki sorgu korunur, sonuna <c>lang=&lt;dil&gt;</c> eklenir.
    /// </summary>
    internal static string LanguageLink(HttpRequest request, string language)
    {
        ArgumentNullException.ThrowIfNull(request);
        var query = new QueryBuilder(OtherParameters(request.Query)) { { QueryName, language } };
        return (request.PathBase + request.Path).ToUriComponent() + query.ToQueryString().ToUriComponent();
    }

    /// <summary>Parametresiz adres: yol ve <c>lang</c> dışındaki sorgu.</summary>
    internal static string WithoutLanguage(HttpRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var query = new QueryBuilder(OtherParameters(request.Query));
        return (request.PathBase + request.Path).ToUriComponent() + query.ToQueryString().ToUriComponent();
    }

    private static IEnumerable<KeyValuePair<string, StringValues>> OtherParameters(IQueryCollection query) =>
        query.Where(parameter => !string.Equals(parameter.Key, QueryName, StringComparison.Ordinal));

    // Tek değer ve tam eşleşme: "tr", "en". Büyük harf ya da bölge etiketi dil seçmez.
    private static string? Supported(StringValues value) => value.Count == 1 ? value[0] switch
    {
        ConsoleText.Turkish => ConsoleText.Turkish,
        ConsoleText.English => ConsoleText.English,
        _ => null,
    } : null;

    private static string? PrimaryTag(StringSegment tag)
    {
        var dash = tag.IndexOf('-');
        var primary = dash < 0 ? tag : tag.Subsegment(0, dash);
        return primary.Equals(ConsoleText.Turkish, StringComparison.OrdinalIgnoreCase) ? ConsoleText.Turkish
            : primary.Equals(ConsoleText.English, StringComparison.OrdinalIgnoreCase) ? ConsoleText.English
            : null;
    }
}
