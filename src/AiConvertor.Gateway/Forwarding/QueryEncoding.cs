using System.Buffers;
using System.Text;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Http;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// <c>query_encoding</c> kipleri (K-042 (n)). <see cref="UpstreamRequestUri"/> sonucu bayt eşit yazar; bu yüzden her
/// kipin çıktısı <see cref="RawUriRules"/>'a uyar.
/// </summary>
internal static class QueryEncoding
{
    private const string LettersAndDigits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    private const string HexDigits = "0123456789ABCDEF";
    private const int EscapeLength = 3; // "%HH"
    private const int MaxUtf8Length = 4;
    private const int StackLimit = 512;

    // RFC 3986 §2.3: kaçışı anlam taşımayan karakterler.
    private static readonly SearchValues<char> Unreserved = SearchValues.Create(LettersAndDigits + "-._~");

    // Kaçışsız yazılmışsa öyle kalan karakterler. '#' ayrılmış karakterdir ama sorguyu bitirirdi (§3.4).
    private static readonly SearchValues<char> Literal =
        SearchValues.Create(LettersAndDigits + "-._~" + ":/?[]@!$&'()*+,;=");

    private static readonly SearchValues<char> FormLiteral = SearchValues.Create(LettersAndDigits + "*-._");

    /// <summary>
    /// Sorguyu kipin biçiminde yazar; baştaki <c>?</c> korunur. False 400 <c>ERR-104</c> demektir: <c>raw</c>'da
    /// iletilemeyen karakter, öteki kiplerde bozuk yüzde dizisi ya da geçersiz UTF-8. Ret durumunda
    /// <paramref name="encoded"/> kullanılmaz. İstisna fırlatılmaz; süre sorgu uzunluğuyla doğrusaldır.
    /// </summary>
    internal static bool TryEncode(QueryEncodingMode mode, string query, out string encoded)
    {
        encoded = query;
        return mode switch
        {
            QueryEncodingMode.Raw => RawUriRules.IsAllowed(query),
            QueryEncodingMode.Rfc3986 => TryRewrite(query, form: false, ref encoded),
            QueryEncodingMode.Standard => TryRewrite(query, form: true, ref encoded),
            _ => false,
        };
    }

    private static bool TryRewrite(string query, bool form, ref string encoded)
    {
        // Bir UTF-8 baytı en çok bir "%HH" olur.
        var capacity = Encoding.UTF8.GetByteCount(query) * EscapeLength;
        char[]? rented = null;
        Span<char> output = capacity <= StackLimit
            ? stackalloc char[StackLimit]
            : (rented = ArrayPool<char>.Shared.Rent(capacity));
        try
        {
            if (!TryWrite(query, form, output, out var length))
            {
                return false;
            }

            // Zaten kipin biçiminde yazılmış sorgu için yeni dize ayrılmaz.
            if (!output[..length].SequenceEqual(query))
            {
                encoded = new string(output[..length]);
            }

            return true;
        }
        finally
        {
            if (rented is not null)
            {
                ArrayPool<char>.Shared.Return(rented);
            }
        }
    }

    private static bool TryWrite(string query, bool form, Span<char> output, out int length)
    {
        length = 0;
        var index = 0;
        if (query.StartsWith('?'))
        {
            output[length++] = '?';
            index = 1;
        }

        Span<byte> character = stackalloc byte[MaxUtf8Length];
        var inValue = false;
        while (index < query.Length)
        {
            var first = query[index];
            if (form && (first == '&' || (first == '=' && !inValue)))
            {
                inValue = first == '=';
                output[length++] = first;
                index++;
                continue;
            }

            if (!TryReadCharacter(query, ref index, character, out var byteCount))
            {
                return false;
            }

            var escaped = first == '%';
            var literals = form ? FormLiteral : escaped ? Unreserved : Literal;
            foreach (var value in character[..byteCount])
            {
                var written = (char)value;
                if (form && (written == ' ' || (written == '+' && !escaped)))
                {
                    output[length++] = '+';
                }
                else if (literals.Contains(written))
                {
                    output[length++] = written;
                }
                else
                {
                    output[length++] = '%';
                    output[length++] = HexDigits[value >> 4];
                    output[length++] = HexDigits[value & 0xF];
                }
            }
        }

        return true;
    }

    // Karakter UTF-8 baytlarıyla okunur. Kaçışlı yazımda bütün baytları kaçışlıdır; yarım kalan, fazla uzun ya da vekil
    // kodlayan dizi ve eşi olmayan vekil geçersizdir.
    private static bool TryReadCharacter(string query, ref int index, Span<byte> utf8, out int byteCount)
    {
        if (query[index] != '%')
        {
            byteCount = 0;
            if (Rune.DecodeFromUtf16(query.AsSpan(index), out var rune, out var consumed) != OperationStatus.Done)
            {
                return false;
            }

            index += consumed;
            byteCount = rune.EncodeToUtf8(utf8);
            return true;
        }

        var read = 0;
        var next = index;
        while (read < utf8.Length && Uri.IsHexEncoding(query, next))
        {
            utf8[read++] = (byte)Uri.HexUnescape(query, ref next);
        }

        var valid = Rune.DecodeFromUtf8(utf8[..read], out _, out byteCount) == OperationStatus.Done;
        index += byteCount * EscapeLength;
        return valid;
    }
}
