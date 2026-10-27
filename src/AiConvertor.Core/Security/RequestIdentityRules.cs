using System.Buffers;

namespace AiConvertor.Core.Security;

/// <summary>
/// İstek kimliğinin dilbilgisi (K-036 (c)): tüketici ve kimlik bilgisi id'leri ile kimlik doğrulama yöntemi. SPI'nin
/// bağlama yöntemleri ve trafik logu kayıt kuralı aynı kuralı çağırır; proxy key <c>client_id</c>'si
/// <see cref="CredentialFormats.IsProxyKeyClientId"/>'tir.
/// </summary>
public static class RequestIdentityRules
{
    /// <summary>
    /// Id'nin en büyük uzunluğu (karakter). Uzak jwt'de kimlik bilgisi id'si <c>jwks:</c> ve 256 karakterlik kid'e ulaşır.
    /// </summary>
    public const int MaxIdLength = 512;

    /// <summary>Yöntem adının en büyük uzunluğu (karakter).</summary>
    public const int MaxMethodLength = 32;

    private static readonly SearchValues<char> MethodChars =
        SearchValues.Create("abcdefghijklmnopqrstuvwxyz0123456789_");

    /// <summary>Id: 1..<see cref="MaxIdLength"/> karakter, her biri yazdırılabilir ASCII (0x20–0x7E).</summary>
    public static bool IsValidId(ReadOnlySpan<char> value) =>
        value.Length is >= 1 and <= MaxIdLength && !value.ContainsAnyExceptInRange(' ', '~');

    /// <summary>
    /// Yöntem: <c>[a-z0-9_]{1,32}</c>. Kapalı küme değil token dilbilgisidir: eklenti politikası kendi yöntem adını yazabilir.
    /// </summary>
    public static bool IsValidMethod(ReadOnlySpan<char> value) =>
        value.Length is >= 1 and <= MaxMethodLength && !value.ContainsAnyExcept(MethodChars);
}
