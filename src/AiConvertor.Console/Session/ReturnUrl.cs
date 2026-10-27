using System.Diagnostics.CodeAnalysis;

namespace AiConvertor.Console.Session;

/// <summary>
/// Girişten sonraki dönüş adresi (T-M8-07 Tasarım 4): yalnız konsolun kendi yolu. Güvenli olmayan değer
/// <see cref="Default"/>'tur; açık yönlendirme ve konsol dışına (ör. <c>/v1</c>) dönüş yoktur.
/// </summary>
internal static class ReturnUrl
{
    /// <summary>Güvenli olmayan ya da boş değerin yerine geçen adres.</summary>
    internal const string Default = "/console";

    /// <summary>Değerin en büyük uzunluğu.</summary>
    internal const int MaxLength = 2_048;

    /// <summary>Değer güvenliyse kendisi, değilse <see cref="Default"/>.</summary>
    internal static string Sanitize(string? value) => IsSafe(value) ? value : Default;

    /// <summary>
    /// Değer güvenli dönüş adresidir: en çok <see cref="MaxLength"/> karakter; <c>/console</c>'un kendisi ya da
    /// <c>/console/</c> veya <c>/console?</c> ile başlar; boşluk, denetim karakteri, ASCII dışı karakter, <c>\</c> ve
    /// <c>//</c> içermez; yolunda <c>.</c> ya da <c>..</c> segmenti ve nokta kaçışı (<c>%2e</c>) yoktur.
    /// </summary>
    /// <remarks>
    /// Konsolun ürettiği dönüş adresi isteğin kaçışlı yolu ve sorgusudur (ASCII); bu yüzden ASCII dışı değer meşru değildir.
    /// Tarayıcı ters bölüyü bölü gibi, nokta segmentini (kaçışlısı dahil) bir üst yol gibi çözer.
    /// </remarks>
    internal static bool IsSafe([NotNullWhen(true)] string? value)
    {
        if (value is null || value.Length is 0 or > MaxLength
            || !(string.Equals(value, Default, StringComparison.Ordinal)
                || value.StartsWith("/console/", StringComparison.Ordinal)
                || value.StartsWith("/console?", StringComparison.Ordinal)))
        {
            return false;
        }

        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            if (c is < '!' or > '~' or '\\' || (c == '/' && i > 0 && value[i - 1] == '/'))
            {
                return false;
            }
        }

        var query = value.IndexOf('?', StringComparison.Ordinal);
        return !HasDotSegment(query < 0 ? value : value.AsSpan(0, query));
    }

    private static bool HasDotSegment(ReadOnlySpan<char> path)
    {
        if (path.Contains("%2e", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        foreach (var range in path.Split('/'))
        {
            if (path[range] is "." or "..")
            {
                return true;
            }
        }

        return false;
    }
}
