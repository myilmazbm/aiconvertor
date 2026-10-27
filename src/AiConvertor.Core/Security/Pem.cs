using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AiConvertor.Core.Security;

/// <summary>
/// Tek <c>CERTIFICATE</c> bloklu PEM'in tek okuyucusu. Kural: metindeki ilk PEM bloğu tamdır, etiketi
/// <c>CERTIFICATE</c>'tir, ardından başka PEM bloğu yoktur ve base64 içeriği geçerlidir. Girdi yüzünden istisna fırlatılmaz.
/// </summary>
public static class Pem
{
    private const string CertificateLabel = "CERTIFICATE";

    /// <summary>Kurala uyan PEM'in DER baytlarını verir; uymayan girdide false. Sertifika ayrıştırılmaz.</summary>
    public static bool TryReadSingleCertificateDer(ReadOnlySpan<char> pem, [NotNullWhen(true)] out byte[]? der)
    {
        der = null;
        if (!PemEncoding.TryFind(pem, out var fields)
            || !pem[fields.Label].Equals(CertificateLabel, StringComparison.Ordinal)
            || PemEncoding.TryFind(pem[fields.Location.End..], out _))
        {
            return false;
        }

        var buffer = new byte[fields.DecodedDataLength];
        if (!Convert.TryFromBase64Chars(pem[fields.Base64Data], buffer, out var written))
        {
            return false;
        }

        der = written == buffer.Length ? buffer : buffer[..written];
        return true;
    }

    /// <summary>
    /// Kurala uyan PEM'deki sertifikayı (özel anahtarsız) yükler. Kurala uymayan girdide ve sertifika olmayan DER'de false.
    /// </summary>
    public static bool TryLoadSingleCertificate(ReadOnlySpan<char> pem, [NotNullWhen(true)] out X509Certificate2? certificate)
    {
        certificate = null;
        if (!TryReadSingleCertificateDer(pem, out var der))
        {
            return false;
        }

        try
        {
            certificate = X509CertificateLoader.LoadCertificate(der);
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}
