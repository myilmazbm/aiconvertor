using System.Buffers;
using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace AiConvertor.Core.Sync;

/// <summary>
/// Worker kayıt token'ı: <c>aic1.&lt;id&gt;.&lt;secret&gt;.&lt;pin&gt;</c> (109 karakter; docs/senkron-protokolu.md
/// "Kayıt token'ı"). Id 16 küçük harf hex, secret 32 rastgele baytın ve pin iç CA sertifikası DER'inin SHA-256'sının
/// dolgusuz base64url yazımıdır. Secret hiçbir mesaja, istisnaya ya da <see cref="ToString"/> çıktısına yazılmaz.
/// </summary>
public sealed class EnrollmentToken
{
    private const string Prefix = "aic1.";
    private const int IdChars = 16;
    private const int DigestChars = 43;
    private const int TextLength = 109;
    private const int SecretStart = IdChars + 1;
    private const int PinStart = SecretStart + DigestChars + 1;

    private static readonly SearchValues<char> LowerHex = SearchValues.Create("0123456789abcdef");
    private static readonly SearchValues<char> Base64UrlChars =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");

    private readonly byte[] _secret;
    private readonly byte[] _caSha256;

    private EnrollmentToken(string id, byte[] secret, byte[] caSha256)
    {
        Id = id;
        _secret = secret;
        _caSha256 = caSha256;
    }

    /// <summary>Token kimliği (16 küçük harf hex); gizli değildir.</summary>
    public string Id { get; }

    /// <summary>Pin: iç CA sertifikası DER'inin SHA-256 özeti (32 bayt).</summary>
    public ReadOnlyMemory<byte> CaSha256 => _caSha256;

    /// <summary>Yeni token üretir; metin biçimi yalnız <paramref name="text"/>'te döner.</summary>
    /// <exception cref="ArgumentException">Özet 32 bayt değil.</exception>
    public static EnrollmentToken Create(ReadOnlySpan<byte> caSha256, out string text)
    {
        if (caSha256.Length != SHA256.HashSizeInBytes)
        {
            throw new ArgumentException("The CA certificate digest must be 32 bytes.", nameof(caSha256));
        }

        var token = new EnrollmentToken(
            Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(IdChars / 2)),
            RandomNumberGenerator.GetBytes(SHA256.HashSizeInBytes),
            caSha256.ToArray());
        text = string.Concat(
            Prefix, token.Id, ".", Base64Url.EncodeToString(token._secret), ".", Base64Url.EncodeToString(caSha256));
        return token;
    }

    /// <summary>Metni katı biçimde ayrıştırır; biçim dışı her girdide false döner.</summary>
    public static bool TryParse(string? text, [NotNullWhen(true)] out EnrollmentToken? token)
    {
        token = null;
        if (text is not { Length: TextLength } || !text.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return false;
        }

        var body = text.AsSpan(Prefix.Length);
        if (body[IdChars] != '.' || body[PinStart - 1] != '.' || body[..IdChars].ContainsAnyExcept(LowerHex))
        {
            return false;
        }

        var secret = DecodeDigest(body.Slice(SecretStart, DigestChars));
        var pin = DecodeDigest(body.Slice(PinStart, DigestChars));
        if (secret is null || pin is null)
        {
            return false;
        }

        token = new EnrollmentToken(body[..IdChars].ToString(), secret, pin);
        return true;
    }

    /// <summary>Secret'ın (32 bayt) SHA-256 özeti; kontrol düzlemi token belgesinde yalnız bunu saklar.</summary>
    public byte[] ComputeSecretHash() => SHA256.HashData(_secret);

    /// <summary>Secret'ın özetini saklanan özetle sabit zamanda karşılaştırır.</summary>
    public bool SecretMatches(ReadOnlySpan<byte> storedHash)
    {
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(_secret, hash);
        return CryptographicOperations.FixedTimeEquals(hash, storedHash);
    }

    public override string ToString() => Prefix + Id + ".***";

    // Yalnız kanonik yazım kabul edilir: son karakterin kullanılmayan bitleri sıfır olmalıdır. Böylece bir secret'ın
    // tek bir metin biçimi olur. TryDecodeFromChars geçersiz girdide istisna fırlattığı için OperationStatus'lu
    // sürüm kullanılır.
    private static byte[]? DecodeDigest(ReadOnlySpan<char> text)
    {
        Span<byte> bytes = stackalloc byte[SHA256.HashSizeInBytes];
        Span<char> canonical = stackalloc char[DigestChars];
        if (text.ContainsAnyExcept(Base64UrlChars)
            || Base64Url.DecodeFromChars(text, bytes, out _, out var written) != OperationStatus.Done
            || written != bytes.Length
            || Base64Url.EncodeToChars(bytes, canonical) != DigestChars
            || !canonical.SequenceEqual(text))
        {
            return null;
        }

        return bytes.ToArray();
    }
}
