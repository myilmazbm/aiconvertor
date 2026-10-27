using System.Globalization;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.ControlPlane.Http;

/// <summary><c>If-Match</c> başlığının kaynağın güncel sürümüne göre sonucu.</summary>
internal enum EntityTagMatch
{
    /// <summary>Başlık yok ya da <c>*</c>: 428 ERR-606.</summary>
    Missing,

    /// <summary>Değer güncel ETag değil (zayıf ETag, liste, tırnaksız değer, birden çok başlık dahil): 412 ERR-605.</summary>
    Mismatch,

    /// <summary>Değer güncel ETag'dir.</summary>
    Match,
}

/// <summary>
/// Güçlü ve tırnaklı ETag'ler (docs/yonetim-api.md "ETag ve If-Match"): değer belgenin depo sürümüdür, ör. <c>"3"</c>.
/// Tek kaynaklı (singleton) belge henüz yokken sürüm 0 sayılır. Kaynak uçları If-Match değerlendirmesini, belge okumasını
/// ve yazmayı tek bir yazma işleminde yapar (FR-20.6).
/// </summary>
internal static class EntityTag
{
    /// <summary>Sürümün ETag'i: <c>"&lt;sürüm&gt;"</c>.</summary>
    public static string Format(long version)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(version);
        return string.Create(CultureInfo.InvariantCulture, $"\"{version}\"");
    }

    /// <summary>
    /// <c>If-Match</c>'i değerlendirir. Karşılaştırma güçlü ve bayt bayttır (ordinal); ETag opak olduğundan
    /// <c>"03"</c> gibi başka bir yazım <c>"3"</c> ile eşleşmez.
    /// </summary>
    public static EntityTagMatch Evaluate(HttpRequest request, long currentVersion)
    {
        ArgumentNullException.ThrowIfNull(request);
        var values = request.Headers.IfMatch;
        if (values.Count == 0 || (values.Count == 1 && string.Equals(values[0], "*", StringComparison.Ordinal)))
        {
            return EntityTagMatch.Missing;
        }

        return values.Count == 1 && string.Equals(values[0], Format(currentVersion), StringComparison.Ordinal)
            ? EntityTagMatch.Match
            : EntityTagMatch.Mismatch;
    }
}
