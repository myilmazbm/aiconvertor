using System.Globalization;
using System.Text;

namespace AiConvertor.Console.Api;

/// <summary>
/// <c>/v1</c> yollarının kurucusu (T-M8-07 Tasarım 1): yol parçaları <see cref="Uri.EscapeDataString(string)"/>'den
/// geçer. Örnek: <c>Format("/v1/environments/{0}/variables/{1}", env, name)</c>.
/// </summary>
internal static class ApiPath
{
    /// <summary>
    /// Şablondaki <c>{0}</c>, <c>{1}</c>, … yerine kaçışlı parçaları yazar. Şablonun en büyük yer tutucusu parça
    /// sayısıyla eşleşmelidir.
    /// </summary>
    /// <exception cref="ArgumentNullException">Şablon, dizi ya da bir parça null.</exception>
    /// <exception cref="ArgumentException">
    /// Parça boş, <c>.</c> ya da <c>..</c>; ya da yer tutucu sayısı parça sayısından farklı.
    /// </exception>
    /// <exception cref="FormatException">Şablon bileşik biçim değil.</exception>
    internal static string Format(string template, params string[] segments)
    {
        ArgumentNullException.ThrowIfNull(template);
        ArgumentNullException.ThrowIfNull(segments);
        var format = CompositeFormat.Parse(template);
        if (format.MinimumArgumentCount != segments.Length)
        {
            throw new ArgumentException(
                "The path template placeholders do not match the number of segments.", nameof(segments));
        }

        var escaped = new object?[segments.Length];
        for (var i = 0; i < segments.Length; i++)
        {
            escaped[i] = Escape(segments[i]);
        }

        return string.Format(CultureInfo.InvariantCulture, format, escaped);
    }

    // Kaçış noktayı değiştirmez: "." ve ".." parçası bir üst yola çıkardı (istemcinin yol koruması da reddeder).
    private static string Escape(string segment)
    {
        ArgumentNullException.ThrowIfNull(segment);
        if (segment.Length == 0 || segment is "." or "..")
        {
            throw new ArgumentException("A path segment must not be empty, '.' or '..'.", nameof(segment));
        }

        return Uri.EscapeDataString(segment);
    }
}
