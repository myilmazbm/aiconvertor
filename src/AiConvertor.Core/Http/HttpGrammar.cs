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

    // RFC 9110 §5.5: HTAB dışındaki denetim karakterleri (0x00–0x1F) ve DEL.
    private static readonly SearchValues<char> FieldValueControls = SearchValues.Create(
        "\0\u0001\u0002\u0003\u0004\u0005\u0006\u0007\b\n\v\f\r\u000E\u000F\u0010\u0011\u0012\u0013\u0014\u0015\u0016"
        + "\u0017\u0018\u0019\u001A\u001B\u001C\u001D\u001E\u001F\u007F");

    /// <summary>Değer boş değilse ve yalnız <see cref="TokenChars"/> içeriyorsa true.</summary>
    public static bool IsToken(ReadOnlySpan<char> value) => !value.IsEmpty && !value.ContainsAnyExcept(TokenChars);

    /// <summary>
    /// Değer yalnız HTAB ve 0x20–0x7E içeriyorsa true; boş değer geçerlidir. Uzunluk sınırı çağıranındır. Gateway'in ya da
    /// yöneticinin yazdığı değer içindir; istemciden gelen değer <see cref="IsWellFormedFieldValue"/> ile denetlenir.
    /// </summary>
    public static bool IsFieldValue(ReadOnlySpan<char> value) => !value.ContainsAnyExcept(FieldValueChars);

    /// <summary>
    /// İletilecek değer biçimce geçerliyse true; boş değer geçerlidir. HTAB dışında denetim karakteri (0x00–0x1F, 0x7F;
    /// RFC 9110 §5.5) taşıyan ya da boşluk ya da HTAB ile başlayan ya da biten (RFC 9113 §8.2.1) değer geçersizdir.
    /// <see cref="IsFieldValue"/>'dan iki farkı vardır: U+0080 ve üstü serbesttir, çünkü istemcinin ASCII dışı değeri bayt
    /// eşit iletilir (K-018); baştaki ve sondaki boşluk reddedilir. Tek satırı denetler: çok satırlı başlıkta satırların
    /// birleşimini çağıran denetler.
    /// </summary>
    public static bool IsWellFormedFieldValue(ReadOnlySpan<char> value) =>
        value.IsEmpty
        || (value[0] is not (' ' or '\t') && value[^1] is not (' ' or '\t') && !value.ContainsAny(FieldValueControls));
}
