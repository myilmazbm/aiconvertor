using AiConvertor.Console.Components;
using AiConvertor.Console.Components.Pages;
using Microsoft.AspNetCore.Components.Endpoints;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;

namespace AiConvertor.Console.Session;

/// <summary>
/// Konsolun oturum kapısı (T-M8-DZ-02; K-037 (c), K-025): konsol dalının son adımıdır; antiforgery'den ve uçtan önce
/// çalışır. Oturum <see cref="ConsoleSession.Current"/>'tır. Kurallar sırayla:
/// <list type="number">
/// <item>Uç <c>Login</c> ise her istekte, öteki uçta geçerli bilet yoksa isteğin gövde sınırı
/// <see cref="SessionlessBodyLimit"/>'tir. Sunucunun <see cref="IHttpMaxRequestBodySizeFeature"/>'ı yazılabilirse sınır
/// ona da yazılır; daha küçük bir sınır büyütülmez.</item>
/// <item>Geçerli bilet yok ve uç bir <see cref="ConsolePage"/>: oturum kapanır (çerez yalnız istek taşıyorsa silinir) ve
/// yanıt girişe 302'dir. Uç, antiforgery ve form okuması çalışmaz; yöntem ve bildirilen uzunluk fark etmez.</item>
/// <item>Sınırlı istekte bildirilen uzunluk sınırı aşarsa <see cref="BadHttpRequestException"/> (413) fırlar; HTML hata
/// ara katmanı onu 413 sayfasına çevirir.</item>
/// <item>Öteki durumda istek sürer. Geçerli bilette (<c>Login</c> dışı) sınır değişmez: form değeri 6 MiB, gövde
/// 8 MiB.</item>
/// </list>
/// </summary>
/// <remarks>
/// Uç meta verisinde <see cref="ComponentTypeMetadata"/> yoksa ya da tipi <see cref="ConsolePage"/>'den türemiyorsa uç
/// sayfa sayılmaz (<c>/</c>, varlık ucu, <c>NotFound</c>, bilinmeyen yol); bu uçlara yalnız gövde sınırı uygulanır. Kapı
/// gövdeyi okumaz: okunmayan gövdeyi sunucu kendisi boşaltır ya da bağlantıyı kapatır.
/// </remarks>
internal sealed class ConsoleSessionGate(RequestDelegate next)
{
    /// <summary>
    /// Kimliksiz konsol isteğinin gövde sınırı (bayt). Giriş formu 1 KiB'ın altındadır; değer yapılandırılmaz (K-025
    /// emsali: <c>/v1</c> girişinin sınırı).
    /// </summary>
    internal const long SessionlessBodyLimit = 16_384;

    public Task InvokeAsync(HttpContext context)
    {
        var page = context.GetEndpoint()?.Metadata.GetMetadata<ComponentTypeMetadata>()?.Type;
        var session = page == typeof(Login) ? null : context.RequestServices.GetRequiredService<ConsoleSession>();
        var signedIn = session?.Current is not null;
        if (signedIn)
        {
            return next(context);
        }

        LimitBody(context);
        if (session is not null && page is not null && typeof(ConsolePage).IsAssignableFrom(page))
        {
            context.Response.Redirect(session.Expire(ReturnsAfterLogin(page)).Location);
            return Task.CompletedTask;
        }

        if (context.Request.ContentLength > SessionlessBodyLimit)
        {
            throw new BadHttpRequestException("The console request body exceeds the limit for this request.",
                StatusCodes.Status413PayloadTooLarge);
        }

        return next(context);
    }

    /// <summary>
    /// Girişten sonra sayfaya dönülür mü: tip <see cref="NoLoginReturnAttribute"/> taşımıyorsa true. Kapının ve
    /// <see cref="ConsolePage"/>'in ortak kuralıdır.
    /// </summary>
    internal static bool ReturnsAfterLogin(Type page)
    {
        ArgumentNullException.ThrowIfNull(page);
        return !page.IsDefined(typeof(NoLoginReturnAttribute), inherit: false);
    }

    // Salt okunur özellik (ör. gövde okunmaya başladı) değiştirilmez; bildirilen uzunluk denetimi yine uygulanır.
    private static void LimitBody(HttpContext context)
    {
        var feature = context.Features.Get<IHttpMaxRequestBodySizeFeature>();
        if (feature is { IsReadOnly: false } && feature.MaxRequestBodySize is null or > SessionlessBodyLimit)
        {
            feature.MaxRequestBodySize = SessionlessBodyLimit;
        }
    }
}
