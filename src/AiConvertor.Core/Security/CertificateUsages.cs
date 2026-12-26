using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AiConvertor.Core.Security;

/// <summary>
/// Genişletilmiş anahtar kullanımı (EKU) OID'leri (5bM-11) ve yaprağın sunucu (K-031 (m)) ile istemci (K-041) kimliği
/// kuralları. Core'da bu OID'ler yalnız burada yazılır; diğer modüllerin kopyaları sonraki görevlerde buraya taşınır.
/// </summary>
public static class CertificateUsages
{
    /// <summary>TLS sunucu kimliği (id-kp-serverAuth).</summary>
    public const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";

    /// <summary>TLS istemci kimliği (id-kp-clientAuth).</summary>
    public const string ClientAuthOid = "1.3.6.1.5.5.7.3.2";

    /// <summary>
    /// Yaprak TLS sunucu kimliği olarak kullanılabilir mi: EKU uzantısı yoksa her kullanım serbesttir; varsa serverAuth
    /// içermelidir. Bozuk kodlanmış EKU uzantısı izin vermez (fail-closed). Ortam keystore'unun
    /// <c>server_certificate</c>'i ve kontrol düzleminin yönetim sertifikası aynı kuralı kullanır.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="leaf"/> null.</exception>
    public static bool AllowsServerAuth(X509Certificate2 leaf) => Allows(leaf, ServerAuthOid);

    /// <summary>
    /// Yaprak TLS istemci kimliği olarak kullanılabilir mi; kural <see cref="AllowsServerAuth"/> ile aynıdır, aranan
    /// kullanım clientAuth'tur. Upstream'in <c>client_certificate</c>'i onu kullanır.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="leaf"/> null.</exception>
    public static bool AllowsClientAuth(X509Certificate2 leaf) => Allows(leaf, ClientAuthOid);

    private static bool Allows(X509Certificate2 leaf, string oid)
    {
        ArgumentNullException.ThrowIfNull(leaf);
        try
        {
            return !leaf.Extensions.OfType<X509EnhancedKeyUsageExtension>().Any()
                || PinnedChain.HasExtendedKeyUsage(leaf, oid);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}
