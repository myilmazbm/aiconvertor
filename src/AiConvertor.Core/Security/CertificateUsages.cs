using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AiConvertor.Core.Security;

/// <summary>
/// Genişletilmiş anahtar kullanımı (EKU) OID'leri (5bM-11) ve sunucu kimliği kuralı (K-031 (m)). Core'da bu OID'ler
/// yalnız burada yazılır; diğer modüllerin kopyaları sonraki görevlerde buraya taşınır.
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
    public static bool AllowsServerAuth(X509Certificate2 leaf)
    {
        ArgumentNullException.ThrowIfNull(leaf);
        try
        {
            return !leaf.Extensions.OfType<X509EnhancedKeyUsageExtension>().Any()
                || PinnedChain.HasExtendedKeyUsage(leaf, ServerAuthOid);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}
