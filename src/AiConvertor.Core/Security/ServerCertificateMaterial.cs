using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AiConvertor.Core.Security;

/// <summary>
/// Keystore malzemesinin (PEM zinciri ve şifresiz özel anahtar PEM'i) tek yükleyicisi (K-031): snapshot doğrulamasının
/// TLS malzemesi aşaması, Gateway'in sunucu bağlamı ve kontrol düzleminin yönetim sertifikası (K-031 (m)) aynı kuralı
/// kullanır.
/// </summary>
public static class ServerCertificateMaterial
{
    /// <summary>Keystore zincirinin en çok sertifika sayısı (yaprak dahil).</summary>
    public const int MaxChainCertificates = 8;

    private const string RsaKeyOid = "1.2.840.113549.1.1.1";
    private const string EcKeyOid = "1.2.840.10045.2.1";

    private enum KeyFormat
    {
        None,
        Pkcs8,
        Rsa,
        Ec,
    }

    /// <summary>
    /// Zinciri (<c>CERTIFICATE</c> blokları, 1–8; ilki yaprak) ve özel anahtarı yükler. Anahtar PEM'i tek bir şifresiz
    /// <c>PRIVATE KEY</c>, <c>RSA PRIVATE KEY</c> ya da <c>EC PRIVATE KEY</c> bloğudur ve yaprağın genel anahtarıyla
    /// eşleşmelidir. Algoritma politikası burada uygulanmaz (snapshot doğrulaması uygular). İstisna fırlatmaz; girdi kurala
    /// uymuyorsa false döner ve hiçbir nesne dışarı verilmez.
    /// </summary>
    /// <param name="certificateChainPem">PEM zinciri.</param>
    /// <param name="privateKeyPem">Şifresiz özel anahtar PEM'i.</param>
    /// <param name="leafWithKey">Özel anahtarlı yaprak; dispose'u çağırandadır. TLS'e vermeden önce
    /// <see cref="TlsCertificates.PrepareForTls"/>'tan geçirilir.</param>
    /// <param name="intermediates">Yapraktan sonraki sertifikalar, PEM sırasıyla; öğelerin dispose'u çağırandadır.</param>
    public static bool TryLoad(
        string certificateChainPem,
        string privateKeyPem,
        [NotNullWhen(true)] out X509Certificate2? leafWithKey,
        [NotNullWhen(true)] out X509Certificate2Collection? intermediates)
    {
        if (privateKeyPem is null)
        {
            leafWithKey = null;
            intermediates = null;
            return false;
        }

        return TryLoad(certificateChainPem, privateKeyPem.AsSpan(), out leafWithKey, out intermediates);
    }

    /// <summary>
    /// <see cref="TryLoad(string, string, out X509Certificate2?, out X509Certificate2Collection?)"/> ile aynı kural;
    /// anahtar PEM'i bir karakter aralığıdır. Çağıran anahtarı silinebilir bir dizide tutar ve kullanımdan sonra sıfırlar
    /// (ör. kontrol düzleminin yönetim sertifikası, K-031 (m)); yükleyici anahtar metninin kopyasını üretmez.
    /// </summary>
    public static bool TryLoad(
        string certificateChainPem,
        ReadOnlySpan<char> privateKeyPem,
        [NotNullWhen(true)] out X509Certificate2? leafWithKey,
        [NotNullWhen(true)] out X509Certificate2Collection? intermediates)
    {
        leafWithKey = null;
        intermediates = null;
        if (certificateChainPem is null
            || !CertificateBundle.TryParse(certificateChainPem, MaxChainCertificates, out var bundle))
        {
            return false;
        }

        // Paket DER'leri okunurken doğrulanmıştır; yükleme yine de başarısız olursa false döner.
        X509Certificate2Collection certificates;
        try
        {
            certificates = bundle.CreateCollection();
        }
        catch (CryptographicException)
        {
            return false;
        }

        X509Certificate2? withKey = null;
        try
        {
            using (var key = LoadKey(certificates[0], privateKeyPem))
            {
                // CopyWithPrivateKey yaprağın genel anahtarıyla eşleşmeyen anahtarı ArgumentException ile reddeder.
                withKey = key switch
                {
                    RSA rsa => certificates[0].CopyWithPrivateKey(rsa),
                    ECDsa ecdsa => certificates[0].CopyWithPrivateKey(ecdsa),
                    _ => null,
                };
            }
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException or PlatformNotSupportedException)
        {
            withKey = null;
        }

        // Anahtarsız yaprak her durumda bırakılır; başarısızlıkta ara sertifikalar da bırakılır.
        certificates[0].Dispose();
        certificates.RemoveAt(0);
        if (withKey is null)
        {
            foreach (var certificate in certificates)
            {
                certificate.Dispose();
            }

            return false;
        }

        leafWithKey = withKey;
        intermediates = certificates;
        return true;
    }

    // Tek blok, öncesinde ve sonrasında yalnız boşluk. Biçim, yaprağın anahtar türüyle birlikte içe aktarımı belirler;
    // içe aktarım tüm DER'i tüketmelidir. Çözülmüş DER kullanımdan sonra sıfırlanır (girdinin sahibi çağırandır).
    private static AsymmetricAlgorithm? LoadKey(X509Certificate2 leaf, ReadOnlySpan<char> text)
    {
        if (!PemEncoding.TryFind(text, out var fields)
            || !text[..fields.Location.Start].IsWhiteSpace()
            || !text[fields.Location.End..].IsWhiteSpace())
        {
            return null;
        }

        var format = FormatOf(text[fields.Label]);
        if (format == KeyFormat.None)
        {
            return null;
        }

        var der = new byte[fields.DecodedDataLength];
        try
        {
            if (!Convert.TryFromBase64Chars(text[fields.Base64Data], der, out var written) || written != der.Length)
            {
                return null;
            }

            return leaf.PublicKey.Oid.Value switch
            {
                RsaKeyOid when format is KeyFormat.Pkcs8 or KeyFormat.Rsa => Import(RSA.Create(), format, der),
                EcKeyOid when format is KeyFormat.Pkcs8 or KeyFormat.Ec => Import(ECDsa.Create(), format, der),
                _ => null,
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(der);
        }
    }

    private static KeyFormat FormatOf(ReadOnlySpan<char> label) => label switch
    {
        "PRIVATE KEY" => KeyFormat.Pkcs8,
        "RSA PRIVATE KEY" => KeyFormat.Rsa,
        "EC PRIVATE KEY" => KeyFormat.Ec,
        _ => KeyFormat.None,
    };

    private static AsymmetricAlgorithm? Import(AsymmetricAlgorithm key, KeyFormat format, byte[] der)
    {
        try
        {
            int read;
            switch (key, format)
            {
                case (_, KeyFormat.Pkcs8):
                    key.ImportPkcs8PrivateKey(der, out read);
                    break;
                case (RSA rsa, KeyFormat.Rsa):
                    rsa.ImportRSAPrivateKey(der, out read);
                    break;
                case (ECDsa ecdsa, KeyFormat.Ec):
                    ecdsa.ImportECPrivateKey(der, out read);
                    break;
                default:
                    read = -1;
                    break;
            }

            if (read == der.Length)
            {
                return key;
            }
        }
        catch (Exception e) when (e is CryptographicException or PlatformNotSupportedException)
        {
            // Aşağıda bırakılır; çağıran false döner.
        }

        key.Dispose();
        return null;
    }
}
