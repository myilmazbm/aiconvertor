using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using AiConvertor.Core.Security;
using AiConvertor.Core.Sync;

namespace AiConvertor.Core.Outbound;

/// <summary>
/// Bileşen kanalında sunucu sertifikasını doğrular (K-023). Sistem saati ve platformun varsayılan doğrulaması
/// kullanılmaz; zincir sabitlenmiş köklerle ve <see cref="OutboundTlsSettings.TimeProvider"/> saatiyle
/// <see cref="PinnedChain"/> üzerinden yeniden kurulur.
/// Sıra: sertifika var → zincir (kök, süre, serverAuth) → EKU uzantısında serverAuth → URI SAN.
/// </summary>
/// <remarks>
/// <see cref="SslPolicyErrors.RemoteCertificateNameMismatch"/> ve varsayılan zincir hataları yok sayılır: kimlik ölçütü
/// ad değil URI SAN'dır (SPIFFE düzeni); varsayılan zincir sistem köklerine ve sistem saatine göre kurulmuştur.
/// </remarks>
internal sealed class ComponentTlsValidator
{
    private readonly IReadOnlyList<X509Certificate2> _roots;
    private readonly string _requiredServerUri;
    private readonly TimeProvider _timeProvider;

    internal ComponentTlsValidator(OutboundTlsSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        _roots = settings.Roots;
        _requiredServerUri = settings.RequiredServerUri;
        _timeProvider = settings.TimeProvider;
    }

    /// <summary><see cref="RemoteCertificateValidationCallback"/> imzası; yalnız bütün ölçütler sağlanırsa true.</summary>
    internal bool Validate(object sender, X509Certificate? certificate, X509Chain? presentedChain, SslPolicyErrors errors)
    {
        // SslStream uzak sertifikayı X509Certificate2 olarak verir; başka bir tip beklenmez ve reddedilir.
        if (certificate is not X509Certificate2 leaf || (errors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0)
        {
            return false;
        }

        if (!PinnedChain.Verify(
                leaf, _roots, presentedChain, _timeProvider.GetUtcNow(), CertificateUsages.ServerAuthOid))
        {
            return false;
        }

        return WorkloadIdentity.GetUris(leaf).Contains(_requiredServerUri, StringComparer.Ordinal);
    }
}
