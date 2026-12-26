using System.Buffers;
using System.Text;
using System.Text.Unicode;
using AiConvertor.Core.Http;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// Ham yolun kanonik biçimi (K-042 (k), (l)): yol iki kez çözülür, <c>\</c> <c>/</c> olur, <c>;…</c> parametreleri
/// atılır ve ardışık <c>/</c> tekilleşir. Rota ve politika bu biçime bakar; backend'in kanonikten farklı okuyabileceği
/// yol reddedilir. Kanonik biçimin tek kaynağı bu tiptir.
/// </summary>
internal static class CanonicalRequestPath
{
    // Kodlu ';' ilk çözümden sonra parametreyi açar; o düzeyde ayrıştıran backend için parametrenin başı odur.
    private static readonly SearchValues<string> ParameterStarts =
        SearchValues.Create([";", "%3B"], StringComparison.OrdinalIgnoreCase);

    // Parametreyi çözümden önce atan backend bu dizilerin ardını da atar, sonra atan backend segment sayar.
    private static readonly SearchValues<string> AmbiguousParameterEscapes =
        SearchValues.Create(["%2F", "%5C", "%25"], StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Sorgusuz ham yolun kanonik biçimini verir. False ret demektir ve <paramref name="canonicalPath"/> boştur; istisna
    /// fırlatılmaz. Süre yol uzunluğuyla doğrusaldır.
    /// </summary>
    /// <param name="rawPath">
    /// <see cref="RawRequestPath"/>'in verdiği ham yol. O tipin karakter ve yüzde dizisi kuralını sağlamayan metin burada
    /// da reddedilir. Tek fark ham <c>\</c>'dir: o tip onu reddeder, burada <c>/</c> olur.
    /// </param>
    public static bool TryCreate(string rawPath, out string canonicalPath)
    {
        canonicalPath = string.Empty;
        if (rawPath is not ['/', ..]
            || !RawUriRules.IsAllowed(rawPath)
            || RawRequestPath.HasInvalidEscape(rawPath)
            || HasAmbiguousParameter(rawPath)
            || HasDotSegment(rawPath)
            || !TryDecode(rawPath, out var once)
            || HasDotSegment(once)
            || !TryDecode(once, out var twice)
            || HasDotSegment(twice)
            || HasControlOrEscape(twice))
        {
            return false;
        }

        canonicalPath = Normalize(twice);
        return true;
    }

    private static bool HasAmbiguousParameter(ReadOnlySpan<char> rawPath)
    {
        foreach (var range in rawPath.SplitAny('/', '\\'))
        {
            var segment = rawPath[range];
            var parameter = segment.IndexOfAny(ParameterStarts);
            if (parameter >= 0 && segment[parameter..].ContainsAny(AmbiguousParameterEscapes))
            {
                return true;
            }
        }

        return false;
    }

    // Segment, parametresi atılmış olarak denetlenir; "..;a=b" böyle yakalanır ve parametresiz ".." aynı kalır.
    private static bool HasDotSegment(ReadOnlySpan<char> path)
    {
        foreach (var range in path.SplitAny('/', '\\'))
        {
            if (RawUriRules.HasDotSegment(WithoutParameters(path[range])))
            {
                return true;
            }
        }

        return false;
    }

    private static ReadOnlySpan<char> WithoutParameters(ReadOnlySpan<char> segment)
    {
        var parameter = segment.IndexOf(';');
        return parameter < 0 ? segment : segment[..parameter];
    }

    /// <summary>
    /// Yüzde dizilerini bir kez çözer; geçersiz dizi düz metin kalır. Sonuç geçerli UTF-8 değilse false döner, yerine
    /// koyma karakteri üretilmez.
    /// </summary>
    private static bool TryDecode(string text, out string decoded)
    {
        decoded = text;
        if (!text.AsSpan().Contains('%'))
        {
            return true;
        }

        var buffer = ArrayPool<byte>.Shared.Rent(Encoding.UTF8.GetMaxByteCount(text.Length));
        try
        {
            var length = 0;
            for (var index = 0; index < text.Length;)
            {
                if (Uri.IsHexEncoding(text, index))
                {
                    buffer[length++] = (byte)Uri.HexUnescape(text, ref index);
                    continue;
                }

                var next = text.IndexOf('%', index + 1);
                var literal = text.AsSpan(index, (next < 0 ? text.Length : next) - index);
                length += Encoding.UTF8.GetBytes(literal, buffer.AsSpan(length));
                index += literal.Length;
            }

            var bytes = buffer.AsSpan(0, length);
            if (!Utf8.IsValid(bytes))
            {
                return false;
            }

            decoded = Encoding.UTF8.GetString(bytes);
            return true;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    // İkinci çözüm yalnız %HH dizisini değiştirir; ilk çözümün denetim karakteri de bu yüzden burada görünür. Kalan %HH,
    // bir kez daha çözen backend'in başka bir yol göreceğini gösterir.
    private static bool HasControlOrEscape(string twiceDecoded)
    {
        for (var i = 0; i < twiceDecoded.Length; i++)
        {
            if (char.IsControl(twiceDecoded[i]) || Uri.IsHexEncoding(twiceDecoded, i))
            {
                return true;
            }
        }

        return false;
    }

    private static string Normalize(string path)
    {
        if (!path.AsSpan().ContainsAny('\\', ';') && !path.Contains("//", StringComparison.Ordinal))
        {
            return path;
        }

        var normalized = new StringBuilder(path.Length);
        var rest = path.AsSpan(1);
        foreach (var range in rest.SplitAny('/', '\\'))
        {
            // Boş segment (parametresi atılınca boşalan dahil) ikinci bir ayırıcı üretmez.
            if (normalized.Length == 0 || normalized[^1] != '/')
            {
                normalized.Append('/');
            }

            normalized.Append(WithoutParameters(rest[range]));
        }

        return normalized.ToString();
    }
}
