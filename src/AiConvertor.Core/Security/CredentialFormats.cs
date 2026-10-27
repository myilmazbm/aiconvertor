using System.Buffers;
using System.Buffers.Text;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace AiConvertor.Core.Security;

/// <summary>
/// Kimlik bilgisi biçimlerinin modüllerin paylaştığı kuralları (K-028 (c), K-034 (a); docs/kimlik.md "Kimlik bilgisi
/// biçimleri"): secret özetinin biçimi, yazımı ve karşılaştırması ve 16 rastgele baytın küçük harf hex yazımı olan kimlik.
/// Özet yazımı (<see cref="WriteDigest"/>) tek yerdedir; Identity özeti onunla üretir (T-M7-03 (1)). Karşılaştırma
/// (<see cref="MatchesHash"/>) Identity, SPI ve yerleşik <c>proxy-key</c> politikasının ortak kuralıdır; snapshot
/// doğrulaması (proxy key) yalnız biçimi denetler.
/// </summary>
public static class CredentialFormats
{
    /// <summary>Secret özetinin biçim sürümü öneki.</summary>
    public const string HashPrefix = "s1:";

    /// <summary>Kimliğin uzunluğu: 16 rastgele baytın küçük harf hex yazımı.</summary>
    public const int IdLength = 32;

    /// <summary>
    /// Proxy key <c>client_id</c>'sinin öneki (K-034 (a)). Önekin tek tanımıdır: snapshot doğrulaması, kontrol düzlemi
    /// belgesi ve istek kimliği dilbilgisi buna başvurur.
    /// </summary>
    public const string ProxyKeyClientIdPrefix = "pk-";

    /// <summary>Özetin önek dışındaki uzunluğu: SHA-256'nın dolgusuz base64url yazımı (43 karakter).</summary>
    public const int DigestChars = 43;

    // Özetin uzunluğu: önek (3) ve özet; desen eşleşmesi sabit ister.
    private const int HashChars = 3 + DigestChars;

    // UTF-8 en çok 3 bayt/UTF-16 birimi; bu uzunluğa kadarki secret yığında kodlanır (API anahtarı 80 karakterdir).
    private const int StackSecretChars = 128;

    private static readonly SearchValues<char> LowerHexChars = SearchValues.Create("0123456789abcdef");

    private static readonly SearchValues<char> Base64UrlChars =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");

    /// <summary>Özet biçimi: <see cref="HashPrefix"/> ve 43 base64url karakter (dolgusuz).</summary>
    public static bool IsHashFormat(ReadOnlySpan<char> value) =>
        value.Length == HashPrefix.Length + DigestChars
        && value.StartsWith(HashPrefix, StringComparison.Ordinal)
        && !value[HashPrefix.Length..].ContainsAnyExcept(Base64UrlChars);

    /// <summary>Kimlik biçimi: <see cref="IdLength"/> küçük harf hex karakter.</summary>
    public static bool IsLowerHexId(ReadOnlySpan<char> value) =>
        value.Length == IdLength && !value.ContainsAnyExcept(LowerHexChars);

    /// <summary>Proxy key <c>client_id</c> biçimi: <see cref="ProxyKeyClientIdPrefix"/> ve <see cref="IdLength"/> küçük harf hex.</summary>
    public static bool IsProxyKeyClientId(ReadOnlySpan<char> value) =>
        value.StartsWith(ProxyKeyClientIdPrefix, StringComparison.Ordinal)
        && IsLowerHexId(value[ProxyKeyClientIdPrefix.Length..]);

    /// <summary>
    /// <paramref name="secret"/>'ın <c>s1</c> özetini saklanan <paramref name="hash"/>'le sabit zamanda karşılaştırır
    /// (K-028 (c), K-034 (g)): <c>s1</c> = SHA-256(UTF-8(secret))'in dolgusuz base64url yazımı. İçerik
    /// <see cref="CryptographicOperations.FixedTimeEquals"/> ile karşılaştırılır. Null özet, tanınmayan önek (ör.
    /// <c>s2:</c>), uzunluk farkı ve base64url dışı özet false'tur (fail-closed); girdi yüzünden istisna fırlatılmaz.
    /// </summary>
    public static bool MatchesHash(ReadOnlySpan<char> secret, string hash)
    {
        // Özet her durumda hesaplanır: saklanan değerin biçimi süreyi değiştirmesin.
        Span<char> expected = stackalloc char[DigestChars];
        WriteDigest(secret, expected);

        // Önek ve uzunluk gizli değildir; içerik yalnız FixedTimeEquals ile karşılaştırılır. Beklenen yazım yalnız
        // base64url karakterleri içerdiği için base64url dışı özet burada eşleşmez.
        if (hash is not { Length: HashChars } || !hash.StartsWith(HashPrefix, StringComparison.Ordinal))
        {
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(
            MemoryMarshal.AsBytes(expected), MemoryMarshal.AsBytes(hash.AsSpan(HashPrefix.Length)));
    }

    /// <summary>
    /// <paramref name="secret"/>'ın <c>s1</c> özetini önek olmadan yazar: SHA-256(UTF-8(secret))'in dolgusuz base64url
    /// yazımı, <paramref name="destination"/>'ın ilk <see cref="DigestChars"/> karakterine. Eşi olmayan vekil UTF-8'de
    /// U+FFFD olur; girdi yüzünden istisna fırlatılmaz. Secret'ın UTF-8 kopyası tampondan silinir.
    /// </summary>
    /// <exception cref="ArgumentException"><paramref name="destination"/> <see cref="DigestChars"/> karakterden kısa.</exception>
    public static void WriteDigest(ReadOnlySpan<char> secret, Span<char> destination)
    {
        if (destination.Length < DigestChars)
        {
            throw new ArgumentException("The destination must hold at least 43 characters.", nameof(destination));
        }

        byte[]? rented = null;
        Span<byte> utf8 = secret.Length <= StackSecretChars
            ? stackalloc byte[StackSecretChars * 3]
            : (rented = ArrayPool<byte>.Shared.Rent(Encoding.UTF8.GetByteCount(secret)));
        var written = 0;
        try
        {
            // Encoding.UTF8 eşi olmayan vekili U+FFFD ile değiştirir; girdi yüzünden istisna fırlatmaz.
            written = Encoding.UTF8.GetBytes(secret, utf8);
            Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
            SHA256.HashData(utf8[..written], digest);
            Base64Url.EncodeToChars(digest, destination);
        }
        finally
        {
            // Tampon secret'ı taşır.
            CryptographicOperations.ZeroMemory(utf8[..written]);
            if (rented is not null)
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }
}
