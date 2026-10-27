using System.Security.Cryptography;
using AiConvertor.Identity.Credentials;

namespace AiConvertor.Identity.Tokens;

/// <summary>Ortamın ES256 imza anahtarı malzemesini üretir (docs/kimlik.md "İmza anahtarları", K-028 (d)).</summary>
public static class SigningKeyMaterial
{
    /// <summary><c>kid</c>'in uzunluğu: 8 rastgele baytın küçük harf hex yazımı.</summary>
    internal const int KidLength = 16;

    /// <summary><c>kid</c> biçimi: 16 küçük harf hex.</summary>
    internal static bool IsKid(string? value) =>
        value is { Length: KidLength } && !value.AsSpan().ContainsAnyExcept(CredentialSecrets.LowerHex);

    /// <summary>Yeni bir P-256 anahtar çifti ve rastgele <c>kid</c> üretir.</summary>
    public static SigningKeyPair Generate()
    {
        Span<byte> kid = stackalloc byte[KidLength / 2];
        RandomNumberGenerator.Fill(kid);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new SigningKeyPair(
            Convert.ToHexStringLower(kid), ecdsa.ExportPkcs8PrivateKey(), ecdsa.ExportSubjectPublicKeyInfo());
    }
}

/// <summary>Üretilmiş imza anahtarı: <c>kid</c>, PKCS#8 özel anahtar ve SPKI genel anahtar (DER).</summary>
/// <param name="Kid">Anahtar kimliği: 16 küçük harf hex.</param>
/// <param name="Pkcs8PrivateKey">Şifresiz PKCS#8 özel anahtar.</param>
/// <param name="SubjectPublicKeyInfo">SPKI genel anahtar.</param>
public sealed record SigningKeyPair(string Kid, byte[] Pkcs8PrivateKey, byte[] SubjectPublicKeyInfo)
{
    /// <summary><c>SigningKeyPair(&lt;Kid&gt;)</c>; anahtar baytlarını içermez.</summary>
    public override string ToString() => $"SigningKeyPair({Kid})";
}
