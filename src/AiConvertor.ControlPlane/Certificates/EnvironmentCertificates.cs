using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AiConvertor.Api.Contracts.Environments;
using AiConvertor.ControlPlane.Configuration;
using AiConvertor.ControlPlane.Deployment;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Security;
using AiConvertor.Storage;

namespace AiConvertor.ControlPlane.Certificates;

/// <summary>
/// Ortamın etkin revizyonundaki TLS sertifikaları (FR-17.4, K-031 (g)). Liste ucu
/// (<see cref="EnvironmentCertificateEndpoints"/>) ve merkezi süre uyarısı (<see cref="EnvironmentCertificateMonitor"/>)
/// aynı okumayı kullanır: etkin revizyonun içeriği <see cref="RevisionCodec"/> ile çözülür ve envanter
/// <see cref="TlsInventory"/>'dir. <c>${…}</c> başvuruları çözülmez; özel anahtar değişkeni okunmaz ve yanıta girmez.
/// </summary>
internal sealed class EnvironmentCertificates(EnvironmentRevisions revisions, RevisionCodec codec)
{
    /// <summary>
    /// Okuma işleminde ortamın etkin revizyonunu ve envanterini okur. Etkin revizyon yoksa revizyon null, envanter
    /// boştur. Ortamın varlığı denetlenmez (çağıranın işidir).
    /// </summary>
    /// <exception cref="InvalidOperationException">Etkin revizyonun kaydı yok.</exception>
    /// <exception cref="EnvelopeDecryptionException">Revizyon içeriğinin zarfı çözülemedi.</exception>
    /// <exception cref="InvalidDataException">Revizyon içeriği geçerli bir snapshot değil.</exception>
    public async Task<ActiveCertificates> ReadAsync(IConfigTransaction transaction, string environment,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(transaction);
        var active = await revisions.GetActiveAsync(transaction, environment, ct);
        if (active == 0)
        {
            return new ActiveCertificates(null, []);
        }

        var record = await transaction.GetRevisionRecordAsync(environment, active, ct)
            ?? throw new InvalidOperationException("The active revision record does not exist.");
        var snapshot = codec.Decode(environment, active, record.Content);
        return new ActiveCertificates(active, TlsInventory.Read(snapshot.Environment.Tls));
    }

    /// <summary>
    /// Yanıt gövdesi: sıra envanter sırasıdır. Aşama ve kalan gün öğenin en erken bitişine göre <paramref name="now"/>
    /// anında hesaplanır (<see cref="CertificateExpiry"/>).
    /// </summary>
    internal static EnvironmentCertificateList ToList(string environment, ActiveCertificates active, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(active);
        var items = new List<EnvironmentCertificateEntry>(active.Items.Count);
        foreach (var item in active.Items)
        {
            var certificates = new List<CertificateSummary>(item.Certificates.Count);
            foreach (var der in item.Certificates)
            {
                certificates.Add(Summary(der.Span));
            }

            items.Add(new EnvironmentCertificateEntry
            {
                Kind = KindName(item.Kind),
                Name = item.Name,
                NotAfter = item.EarliestNotAfter,
                RemainingDays = CertificateExpiry.RemainingDays(item.EarliestNotAfter, now),
                Stage = StageName(CertificateExpiry.Stage(item.EarliestNotAfter, now)),
                Certificates = certificates,
            });
        }

        return new EnvironmentCertificateList { Environment = environment, Revision = active.Revision, Items = items };
    }

    /// <summary>Sözleşmedeki tür adı (<see cref="CertificateKinds"/>).</summary>
    internal static string KindName(TlsMaterialKind kind) =>
        kind == TlsMaterialKind.Keystore ? CertificateKinds.Keystore : CertificateKinds.Truststore;

    /// <summary>Sözleşmedeki aşama adı (<see cref="CertificateExpiryStages"/>).</summary>
    internal static string StageName(CertificateExpiryStage stage) => stage switch
    {
        CertificateExpiryStage.Days30 => CertificateExpiryStages.Days30,
        CertificateExpiryStage.Days14 => CertificateExpiryStages.Days14,
        CertificateExpiryStage.Days7 => CertificateExpiryStages.Days7,
        CertificateExpiryStage.Expired => CertificateExpiryStages.Expired,
        _ => CertificateExpiryStages.Ok,
    };

    /// <summary>DER'in SHA-256'sı, 64 küçük harf hex.</summary>
    internal static string Sha256(ReadOnlySpan<byte> der) => Convert.ToHexStringLower(SHA256.HashData(der));

    // DER'ler envanterde sertifika olarak doğrulanmıştır; açma burada istisnasızdır.
    private static CertificateSummary Summary(ReadOnlySpan<byte> der)
    {
        using var certificate = X509CertificateLoader.LoadCertificate(der);
        return new CertificateSummary
        {
            Subject = certificate.Subject,
            Issuer = certificate.Issuer,
            Sha256 = Sha256(der),
            NotBefore = new DateTimeOffset(certificate.NotBefore.ToUniversalTime(), TimeSpan.Zero),
            NotAfter = CertificateExpiry.NotAfterUtc(certificate),
        };
    }
}

/// <summary>Etkin revizyon (yoksa null) ve onun TLS envanteri (<see cref="TlsInventory.Read"/> sırasıyla).</summary>
internal sealed record ActiveCertificates(long? Revision, IReadOnlyList<TlsInventoryItem> Items);
