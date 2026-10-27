using System.Buffers;
using Microsoft.Extensions.Primitives;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// İsteğin korelasyon kimliği (MR-11). Gelen değer güvenli biçimdeyse korunur; değilse yenisi üretilir. Kimlik loglara,
/// backend isteğine ve istemci yanıtına aynen yazıldığı için karakter kümesi dar tutulur.
/// </summary>
internal static class CorrelationId
{
    public const string HeaderName = "X-Correlation-ID";

    private const int MaxLength = 64;

    // Yalnız ASCII: 'ı' gibi harfler ve boşluk/denetim karakterleri log ve başlık enjeksiyonuna kapı açmasın.
    private static readonly SearchValues<char> AllowedChars =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-");

    /// <summary>
    /// Tek değerli, 1–64 karakterlik ve yalnız <c>[A-Za-z0-9._-]</c> içeren gelen değeri döndürür. Aksi halde (çoklu
    /// değer dahil) 32 küçük hex karakterlik yeni bir kimlik üretir.
    /// </summary>
    public static string GetOrCreate(StringValues incoming)
    {
        if (incoming.Count == 1
            && incoming[0] is { Length: > 0 and <= MaxLength } value
            && !value.AsSpan().ContainsAnyExcept(AllowedChars))
        {
            return value;
        }

        return Guid.NewGuid().ToString("N");
    }
}
