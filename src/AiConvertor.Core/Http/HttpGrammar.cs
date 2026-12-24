using System.Buffers;

namespace AiConvertor.Core.Http;

/// <summary>
/// HTTP dilbilgisinin modüllerin paylaştığı kuralları (RFC 9110 §5.6.2 token, §5.5 alan değeri): başlık adı ve
/// parametre adı denetimleri tek yerdedir.
/// </summary>
public static class HttpGrammar
{
    /// <summary>RFC 9110 <c>tchar</c> kümesi: harf, rakam ve <c>!#$%&amp;'*+-.^_`|~</c>.</summary>
    public static SearchValues<char> TokenChars { get; } =
        SearchValues.Create("!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");

    // HTAB ve görünür ASCII ile boşluk: CR, LF ve NUL başlık bölmeye yol açar. Öteki denetim karakterlerini Kestrel
    // yanıtta çalışma anında reddeder; ASCII dışı karakterin kodlaması istemciye ve backend'e göre değişir.
    private static readonly SearchValues<char> FieldValueChars = SearchValues.Create(
        "\t !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~");

    /// <summary>Değer boş değilse ve yalnız <see cref="TokenChars"/> içeriyorsa true.</summary>
    public static bool IsToken(ReadOnlySpan<char> value) => !value.IsEmpty && !value.ContainsAnyExcept(TokenChars);

    /// <summary>
    /// Değer yalnız HTAB ve 0x20–0x7E içeriyorsa true; boş değer geçerlidir. Uzunluk sınırı çağıranındır.
    /// </summary>
    public static bool IsFieldValue(ReadOnlySpan<char> value) => !value.ContainsAnyExcept(FieldValueChars);
}
