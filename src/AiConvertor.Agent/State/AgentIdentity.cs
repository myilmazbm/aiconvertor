using AiConvertor.Core.Sync;

namespace AiConvertor.Agent.State;

/// <summary>
/// Worker'ın kayıtla aldığı kimlik (<c>identity.bin</c>; docs/senkron-protokolu.md "Ajan: yapılandırma ve yerel
/// durum"). Özel anahtar yalnız internal bayt dizisidir; <see cref="ToString"/> onu ve sertifika gövdelerini yazmaz.
/// </summary>
public sealed class AgentIdentity
{
    /// <summary>
    /// <c>identity.bin</c>'in yazılan ve okunabilen tek ana sürümü (5M-9). Aynı ana sürümde alan eklemek sürümü artırmaz;
    /// alan kaldırmak ya da anlamını değiştirmek artırır.
    /// </summary>
    internal const int FormatVersion = 1;

    internal AgentIdentity(
        string workerId,
        string environment,
        byte[] privateKeyPkcs8,
        string certificatePem,
        string caCertificatePem,
        DateTimeOffset notAfter,
        string enrollmentTokenId,
        DateTimeOffset? revokedAt)
    {
        WorkerId = workerId;
        Environment = environment;
        PrivateKeyPkcs8 = privateKeyPkcs8;
        CertificatePem = certificatePem;
        CaCertificatePem = caCertificatePem;
        NotAfter = notAfter;
        EnrollmentTokenId = enrollmentTokenId;
        RevokedAt = revokedAt;
    }

    /// <summary>Worker kimliği (32 küçük harf hex).</summary>
    public string WorkerId { get; }

    /// <summary>Worker'ın kayıtlı olduğu ortam.</summary>
    public string Environment { get; }

    /// <summary>Worker sertifikası (PEM).</summary>
    public string CertificatePem { get; }

    /// <summary>İç CA sertifikası (PEM); bileşen kanalının sabitlenmiş köküdür.</summary>
    public string CaCertificatePem { get; }

    /// <summary>Worker sertifikasının bitiş anı.</summary>
    public DateTimeOffset NotAfter { get; }

    /// <summary>Kaydın yapıldığı kayıt token'ının id'si (gizli değildir).</summary>
    public string EnrollmentTokenId { get; }

    /// <summary>Worker'ın iptal edildiği fark edildiyse o an; aksi null.</summary>
    public DateTimeOffset? RevokedAt { get; }

    /// <summary>Worker sertifikasının özel anahtarı (PKCS#8 DER).</summary>
    internal byte[] PrivateKeyPkcs8 { get; }

    /// <summary><c>AgentIdentity(&lt;ortam&gt;/&lt;Worker id&gt;)</c>; anahtar ve sertifika içermez.</summary>
    public override string ToString() => $"AgentIdentity({Environment}/{WorkerId})";

    /// <summary>
    /// Açılış karar tablosunun "geçerli" ölçütü (docs/senkron-protokolu.md "Ajan: kayıt ve yenileme"): sertifikanın
    /// süresi dolmamış (<c>NotAfter &gt; now</c>) ve Worker iptal edilmemiş.
    /// </summary>
    internal bool IsValidAt(DateTimeOffset now) => NotAfter > now && RevokedAt is null;

    /// <summary>
    /// Grace renew penceresi (K-023 eki; docs/senkron-protokolu.md "Ajan: kayıt ve yenileme"): Worker iptal edilmemiş,
    /// sertifikanın süresi dolmuş (<c>NotAfter ≤ now</c>) ve <c>now &lt; NotAfter + </c><see cref="SyncProtocol.RenewGracePeriod"/>.
    /// Karar yerel saatledir.
    /// </summary>
    internal bool IsInGraceAt(DateTimeOffset now) =>
        RevokedAt is null && NotAfter <= now && now - NotAfter < SyncProtocol.RenewGracePeriod;

    /// <summary>Aynı kimliğin iptal işaretli kopyası.</summary>
    internal AgentIdentity WithRevokedAt(DateTimeOffset revokedAt) => new(
        WorkerId, Environment, PrivateKeyPkcs8, CertificatePem, CaCertificatePem, NotAfter, EnrollmentTokenId, revokedAt);

    /// <summary>Yenilenmiş sertifikalı kopya; ortam, Worker id'si, CA ve token id'si aynı kalır.</summary>
    internal AgentIdentity WithCertificate(byte[] privateKeyPkcs8, string certificatePem, DateTimeOffset notAfter) => new(
        WorkerId, Environment, privateKeyPkcs8, certificatePem, CaCertificatePem, notAfter, EnrollmentTokenId, RevokedAt);

    internal AgentIdentityDocument ToDocument() => new()
    {
        FormatVersion = FormatVersion,
        WorkerId = WorkerId,
        Environment = Environment,
        PrivateKeyPkcs8 = PrivateKeyPkcs8,
        CertificatePem = CertificatePem,
        CaCertificatePem = CaCertificatePem,
        NotAfter = NotAfter,
        EnrollmentTokenId = EnrollmentTokenId,
        RevokedAt = RevokedAt,
    };

    /// <summary>
    /// Belgeyi kimliğe çevirir. <c>format_version</c> yoksa 1 sayılır; 1 değilse (sonraki bir ana sürüm ya da geçersiz
    /// değer) belge okunamaz ve null döner. Ortam adı ya da Worker id'si kurala uymuyorsa ya da zorunlu bir değer boşsa da
    /// null döner: bu değerler ortam eşleşmesinde ve iş yükü URI'sinde kullanılır, bozuk bir dosya onları taşıyamaz.
    /// </summary>
    internal static AgentIdentity? FromDocument(AgentIdentityDocument document)
    {
        ArgumentNullException.ThrowIfNull(document);
        if ((document.FormatVersion ?? FormatVersion) != FormatVersion
            || document.PrivateKeyPkcs8.Length == 0
            || document.CertificatePem.Length == 0
            || document.CaCertificatePem.Length == 0
            || document.EnrollmentTokenId.Length == 0)
        {
            return null;
        }

        try
        {
            // Ortam ve id kuralını Core'daki tek tanımdan uygular.
            _ = WorkloadIdentity.WorkerUri(document.Environment, document.WorkerId);
        }
        catch (ArgumentException)
        {
            return null;
        }

        return new AgentIdentity(
            document.WorkerId,
            document.Environment,
            document.PrivateKeyPkcs8,
            document.CertificatePem,
            document.CaCertificatePem,
            document.NotAfter,
            document.EnrollmentTokenId,
            document.RevokedAt);
    }
}
