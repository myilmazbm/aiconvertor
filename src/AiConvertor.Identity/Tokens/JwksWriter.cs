using System.Buffers;
using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text.Json;
using AiConvertor.Core.Sync;
using AiConvertor.Identity.Sets;

namespace AiConvertor.Identity.Tokens;

/// <summary>
/// İmza anahtarlarının genel anahtarlarından JWKS JSON'unu yazar (docs/kimlik.md "JWKS", RFC 7517). Kimlik dizini bunu
/// dizin kurulurken bir kez çağırır; istek yolunda çalışmaz.
/// </summary>
public static class JwksWriter
{
    // secp256r1 (P-256). Windows CNG eğriyi adıyla, OpenSSL OID'iyle bildirebilir; ikisi de kabul edilir.
    private const string P256Oid = "1.2.840.10045.3.1.7";

    /// <summary>
    /// Her girdi için bir EC anahtarı yazar (etkinde PKCS#8'den, pasifte SPKI'den): <c>kty</c>, <c>crv</c>, <c>x</c>,
    /// <c>y</c>, <c>kid</c>, <c>alg</c>, <c>use</c>; sıra <c>kid</c>'e göre ordinaldir ve <c>d</c> yazılmaz. Bir anahtar
    /// çözülemez ya da içe aktarılamazsa veya eğrisi P-256 değilse false döner.
    /// </summary>
    public static bool TryWrite(IReadOnlyList<SigningKeyEntry> keys, [NotNullWhen(true)] out byte[]? jwks)
    {
        ArgumentNullException.ThrowIfNull(keys);
        jwks = null;

        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteStartArray("keys"u8);
            foreach (var key in keys.OrderBy(k => k.Kid, StringComparer.Ordinal))
            {
                if (!TryReadPublicPoint(key, out var point))
                {
                    return false;
                }

                writer.WriteStartObject();
                writer.WriteString("kty"u8, "EC"u8);
                writer.WriteString("crv"u8, "P-256"u8);
                writer.WriteString("x"u8, Base64Url.EncodeToString(point.X));
                writer.WriteString("y"u8, Base64Url.EncodeToString(point.Y));
                writer.WriteString("kid"u8, key.Kid);
                writer.WriteString("alg"u8, IdentitySetRules.SigningAlgorithm);
                writer.WriteString("use"u8, "sig"u8);
                writer.WriteEndObject();
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
        }

        jwks = buffer.WrittenSpan.ToArray();
        return true;
    }

    private static bool TryReadPublicPoint(SigningKeyEntry key, out ECPoint point)
    {
        point = default;
        var encoded = key.Active ? key.PrivateKey : key.PublicKey;
        if (encoded is null)
        {
            return false;
        }

        var der = new byte[(encoded.Length / 4 * 3) + 3];
        try
        {
            if (!Convert.TryFromBase64String(encoded, der, out var length))
            {
                return false;
            }

            using var ecdsa = ECDsa.Create();
            int read;
            if (key.Active)
            {
                ecdsa.ImportPkcs8PrivateKey(der.AsSpan(0, length), out read);
            }
            else
            {
                ecdsa.ImportSubjectPublicKeyInfo(der.AsSpan(0, length), out read);
            }

            var parameters = ecdsa.ExportParameters(includePrivateParameters: false);
            if (read != length || !IsP256(parameters.Curve) || parameters.Q.X is null || parameters.Q.Y is null)
            {
                return false;
            }

            point = parameters.Q;
            return true;
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException)
        {
            return false;
        }
        finally
        {
            // Etkin anahtarda tampon özel anahtarı taşır.
            CryptographicOperations.ZeroMemory(der);
        }
    }

    // Sabit desen eşleşmesi ordinaldir.
    private static bool IsP256(ECCurve curve) =>
        curve.IsNamed && (curve.Oid.Value is P256Oid || curve.Oid.FriendlyName is "nistP256" or "ECDSA_P256");
}
