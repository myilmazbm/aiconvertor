namespace AiConvertor.Core.Http;

/// <summary>
/// Normalleştirilmeden iletilen URI metninin kuralları (K-042 (m), (n)). .NET bu kipte metni kodlamaz ve nokta
/// segmentlerini çözmez; istek satırını bozacak karakteri ve taban yolundan çıkan segmenti çağıran bu kurallarla
/// reddeder. Gateway ve Outbound Guard aynı kuralı kullanır.
/// </summary>
public static class RawUriRules
{
    private const string EncodedDot = "%2E";

    /// <summary>
    /// Metinde boşluk, denetim karakteri, ASCII dışı karakter ve <c>#</c> yoksa true; boş metin geçerlidir. Yüzde
    /// dizilerinin geçerliliği ve <c>\</c> bu kuralın dışındadır.
    /// </summary>
    public static bool IsAllowed(ReadOnlySpan<char> text) =>
        !text.ContainsAnyExceptInRange('!', '~') && !text.Contains('#');

    /// <summary>
    /// Yolda <c>.</c> ya da <c>..</c> segmenti varsa true. Noktanın <c>%2E</c> yazımı da sayılır; <c>/</c> ve <c>\</c>
    /// segment ayırıcısıdır. Sorguyu ve yol parametresini çağıran ayırır.
    /// </summary>
    public static bool HasDotSegment(ReadOnlySpan<char> path)
    {
        foreach (var range in path.SplitAny('/', '\\'))
        {
            if (IsDotSegment(path[range]))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsDotSegment(ReadOnlySpan<char> segment)
    {
        var dots = 0;
        while (!segment.IsEmpty)
        {
            var length = segment[0] == '.' ? 1
                : segment.StartsWith(EncodedDot, StringComparison.OrdinalIgnoreCase) ? EncodedDot.Length
                : 0;
            if (length == 0 || ++dots > 2)
            {
                return false;
            }

            segment = segment[length..];
        }

        return dots > 0;
    }
}
