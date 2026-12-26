using AiConvertor.Core.Http;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// İstemcinin yazdığı istek hedefinden backend'e iletilecek yolu bayt eşit ayırır (K-042 (k), (l)). Yolun baytları
/// değiştirilmez; güvenle iletilemeyen hedef reddedilir. Politikanın ve rotanın baktığı biçim
/// <see cref="CanonicalRequestPath"/>'tedir.
/// </summary>
internal static class RawRequestPath
{
    private const int EscapeLength = 3; // "%HH"

    /// <summary>
    /// Ham hedefin ilk <c>?</c>'ya kadarki yolunu ve taban yolundan sonraki kısmını verir. False ret demektir; istisna
    /// fırlatılmaz.
    /// </summary>
    /// <param name="rawTarget">İstek satırındaki hedef. Mutlak hedef, <c>*</c> ve boş değer reddedilir.</param>
    /// <param name="basePath">İsteğin eşleştiği taban yolunun çözülmüş yazımı.</param>
    /// <param name="rawPath">Taban yolu dahil, sorgusuz ham yol; ret durumunda boş.</param>
    /// <param name="upstreamPath">
    /// Kalan yolun bayt eşit kopyası; istek taban yolunun kendisiyse ve ret durumunda boş.
    /// </param>
    /// <param name="encodedBasePath">
    /// <paramref name="basePath"/>'in <see cref="EncodeBasePath"/> sonucu. Derlenmiş rota onu bir kez hesaplar; null ise
    /// burada hesaplanır.
    /// </param>
    public static bool TryGetUpstreamPath(
        string? rawTarget, string basePath, out string rawPath, out string upstreamPath, string? encodedBasePath = null)
    {
        rawPath = string.Empty;
        upstreamPath = string.Empty;
        if (rawTarget is not ['/', ..] || basePath is not ['/', ..])
        {
            return false;
        }

        var query = rawTarget.AsSpan().IndexOf('?');
        var path = query < 0 ? rawTarget : rawTarget[..query];
        if (path.AsSpan().Contains('\\') || !RawUriRules.IsAllowed(path) || HasInvalidEscape(path))
        {
            return false;
        }

        if (basePath is "/")
        {
            rawPath = path;
            upstreamPath = path;
            return true;
        }

        encodedBasePath ??= EncodeBasePath(basePath);
        if (!StartsWithBasePath(path, encodedBasePath))
        {
            return false;
        }

        rawPath = path;
        upstreamPath = path[encodedBasePath.Length..];
        return true;
    }

    /// <summary>Taban yolunun kodlu yazımı; ham yolun başı onunla karşılaştırılır.</summary>
    internal static string EncodeBasePath(string basePath) => new PathString(basePath).ToUriComponent();

    /// <summary>Metinde iki onaltılık rakamla sürmeyen bir <c>%</c> varsa true.</summary>
    internal static bool HasInvalidEscape(string text)
    {
        for (var i = text.IndexOf('%', 0); i >= 0; i = text.IndexOf('%', i + 1))
        {
            if (!Uri.IsHexEncoding(text, i))
            {
                return true;
            }
        }

        return false;
    }

    // Aynı baytın başka yazımı (%66iles) kabul edilmez: kalan yolun nerede başladığı ancak tek yazımda kesindir. RFC 3986
    // onaltılık harfin boyunu eşdeğer saydığı için yalnız o serbesttir.
    private static bool StartsWithBasePath(ReadOnlySpan<char> path, ReadOnlySpan<char> encodedBasePath)
    {
        if (path.Length < encodedBasePath.Length
            || (path.Length > encodedBasePath.Length && path[encodedBasePath.Length] != '/'))
        {
            return false;
        }

        // ToUriComponent yalnız bütün %HH dizileri üretir: '%' görülünce ardında iki onaltılık rakam vardır.
        for (int i = 0, length; i < encodedBasePath.Length; i += length)
        {
            length = encodedBasePath[i] == '%' ? EscapeLength : 1;
            var comparison = length == 1 ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;
            if (!path.Slice(i, length).Equals(encodedBasePath.Slice(i, length), comparison))
            {
                return false;
            }
        }

        return true;
    }
}
