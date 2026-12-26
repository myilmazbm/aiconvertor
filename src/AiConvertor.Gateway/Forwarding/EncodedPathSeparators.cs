using System.Buffers;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// Kodlanmış yol ayırıcılarını ve yol parametrelerini tanır (G-13, G-3). Rota kararı Kestrel'in bir kez çözdüğü yoldan
/// verilir; ham yoldaki <c>%2F</c> ve <c>%5C</c> backend'de segment ayırıcısına, <c>%25</c> ikinci bir çözümde yeni bir
/// kodlamaya dönüşebilir. Java servlet kapsayıcıları <c>;</c>'yi yol parametresi ayırıcısı sayar ve <c>..;</c>'yi nokta
/// segmenti gibi çözer. Bu biçimlerden birini taşıyan istek işaretlidir (K-042 (k)): Gateway onu normalleştirmez ve
/// yalnız <c>raw_path: true</c> proxy'nin rotasına uyuyorsa, <see cref="RawRequestPath"/> ile
/// <see cref="CanonicalRequestPath"/> denetimlerinden sonra iletir; öteki durumda reddeder.
/// Büyük/küçük harf gibi kalan yorum farkları belgededir (<c>docs/snapshot-bicimi.md</c> "Rota eşleşmesi ve iletim").
/// </summary>
internal static class EncodedPathSeparators
{
    private static readonly SearchValues<string> EncodedSeparators =
        SearchValues.Create(["%2F", "%5C", "%25", "%3B"], StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Ham istek hedefinin ilk <c>?</c>'ya kadarki kısmı kodlanmış bir ayırıcı (<c>%3B</c> dahil) ya da çözülmüş yol
    /// <c>\</c> veya <c>;</c> içeriyorsa true döner. Ham hedef yoksa yalnız çözülmüş yol denetlenir; sorgu dizesi
    /// denetlenmez.
    /// </summary>
    public static bool IsRejected(HttpContext httpContext)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        ReadOnlySpan<char> target = httpContext.Features.Get<IHttpRequestFeature>()?.RawTarget;
        var query = target.IndexOf('?');
        if (query >= 0)
        {
            target = target[..query];
        }

        return target.ContainsAny(EncodedSeparators) || httpContext.Request.Path.Value.AsSpan().ContainsAny('\\', ';');
    }
}
