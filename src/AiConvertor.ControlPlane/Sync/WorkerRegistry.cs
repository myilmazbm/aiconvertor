using System.Security.Cryptography.X509Certificates;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.Core.Sync;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Sync;

/// <summary>
/// Worker kayıt defteri (K-023): Worker'ın yetkisi <see cref="WorkerDocument"/>'a göre her istekte yeniden verilir
/// (MR-15 sürekli doğrulama). Önbellek yoktur; iptal (belgenin silinmesi) bir sonraki istekte etkilidir. Ekleme,
/// yenileme ve silme çağıranın yazma işleminde yapılır; böylece audit satırıyla birlikte commit edilir ya da geri alınır.
/// </summary>
internal sealed class WorkerRegistry(IConfigStore store, ILogger<WorkerRegistry> logger)
{
    /// <summary>İki sertifika verilişi (kayıt ya da yenileme) ile sonraki yenileme arasındaki en kısa süre (5G-6).</summary>
    internal static readonly TimeSpan MinRenewInterval = TimeSpan.FromSeconds(60);

    /// <summary>
    /// Sertifikanın Worker'ını kayıt defterinde arar. Kimliği URI SAN'dan alır ve belgeyi bir okuma işleminde okur.
    /// Sertifika tek bir geçerli Worker URI'si taşımıyorsa, belge yoksa ya da sunulan seri ne güncel ne önceki seriyse
    /// null döner (fail-closed). Sertifikanın zinciri ve süresi burada denetlenmez; onlar el sıkışmanın ve
    /// yönlendiricinin işidir. Okunamayan ya da sürümü desteklenmeyen belge istisna fırlatır.
    /// </summary>
    public async Task<WorkerIdentity?> AuthorizeAsync(X509Certificate2 certificate, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (!WorkloadIdentity.TryGetWorkerIdentity(certificate, out var environment, out var workerId))
        {
            return null;
        }

        StoredDocument? document;
        await using (var read = await store.BeginAsync(StoreAccess.Read, ct))
        {
            document = await read.GetDocumentAsync(DocumentKinds.Worker, environment, workerId, ct);
        }

        var serial = certificate.SerialNumber;
        if (document is null || !IsKnownSerial(WorkerDocument.Read(document, logger), serial))
        {
            return null;
        }

        return new WorkerIdentity(environment, workerId, serial,
            new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero));
    }

    /// <summary>Yeni Worker'ın belgesini işlemde ekler. Aynı (ortam, id) anahtarında belge varsa false döner.</summary>
    public static Task<bool> TryAddAsync(IConfigTransaction transaction, string environment, string workerId,
        WorkerDocument document, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(transaction);
        ArgumentNullException.ThrowIfNull(document);
        return transaction.TryInsertDocumentAsync(Write(environment, workerId, document), ct);
    }

    /// <summary>
    /// Okuma işleminde ön denetim. Belge yoksa ya da sunulan seri ne güncel ne önceki seriyse
    /// <see cref="RenewDecision.Unknown"/>; <see cref="IsRenewTooSoon"/> ise <see cref="RenewDecision.TooSoon"/>; aksi
    /// halde <see cref="RenewDecision.Allowed"/>. Depoya yazmaz, yazma kilidini almaz.
    /// </summary>
    public async Task<RenewDecision> CheckRenewAsync(WorkerIdentity worker, DateTimeOffset now, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(worker);
        StoredDocument? stored;
        await using (var read = await store.BeginAsync(StoreAccess.Read, ct))
        {
            stored = await read.GetDocumentAsync(DocumentKinds.Worker, worker.Environment, worker.WorkerId, ct);
        }

        return stored is null
            ? RenewDecision.Unknown
            : Decide(WorkerDocument.Read(stored, logger), worker.SerialHex, now);
    }

    /// <summary>
    /// Yenilemeyi işlemde yazar. Belgeyi yeniden okur: belge yoksa ya da seri bilinmiyorsa Unknown, erken ise TooSoon
    /// döner ve belge değişmez. Aksi halde <see cref="Renewed"/> kuralıyla günceller ve Allowed döner. Belge bu arada
    /// değiştiyse (sürüm çakışması) Unknown döner.
    /// </summary>
    public async Task<RenewDecision> TryRenewAsync(IConfigTransaction transaction, WorkerIdentity worker, string newSerial,
        DateTimeOffset notAfter, int maxSchemaVersion, DateTimeOffset now, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(transaction);
        ArgumentNullException.ThrowIfNull(worker);
        var stored = await transaction.GetDocumentAsync(DocumentKinds.Worker, worker.Environment, worker.WorkerId, ct);
        if (stored is null)
        {
            return RenewDecision.Unknown;
        }

        // Ön denetimi birlikte geçen eşzamanlı ikinci istek burada, yazma kilidi altında, ilkinin renewed_at'ini görür.
        var current = WorkerDocument.Read(stored, logger);
        var decision = Decide(current, worker.SerialHex, now);
        if (decision != RenewDecision.Allowed)
        {
            return decision;
        }

        var renewed = Renewed(current, worker.SerialHex, newSerial, notAfter, maxSchemaVersion, now);
        return await transaction.TryUpdateDocumentAsync(
            Write(worker.Environment, worker.WorkerId, renewed), stored.Version, ct) is not null
            ? RenewDecision.Allowed
            : RenewDecision.Unknown;
    }

    /// <summary>Worker'ın belgesini işlemde siler (iptal). Belge yoksa false döner.</summary>
    public static Task<bool> TryRemoveAsync(IConfigTransaction transaction, string environment, string workerId,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(transaction);
        return transaction.TryDeleteDocumentAsync(DocumentKinds.Worker, environment, workerId, null, ct);
    }

    /// <summary>
    /// (ortam, Worker)'ın kayıt defteri belgesi işlemde varsa true. Sayaç birleştiricisi yazımdan önce aynı yazma
    /// işleminde çağırır: tek yazıcı, denetimi iptal ve ortam silmeyle atomik kılar.
    /// </summary>
    public static async Task<bool> IsRegisteredAsync(IConfigTransaction transaction, string environment,
        string workerId, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(transaction);

        // Belge çözülmez: seri ve sürüm yönlendiricide denetlendi; burada yalnız iptalden sonra var olup olmadığı sorulur.
        return await transaction.GetDocumentAsync(DocumentKinds.Worker, environment, workerId, ct) is not null;
    }

    /// <summary>Seri, belgenin güncel ya da önceki serisiyse true (ordinal).</summary>
    internal static bool IsKnownSerial(WorkerDocument document, string serial) =>
        string.Equals(serial, document.CertificateSerial, StringComparison.Ordinal)
        || string.Equals(serial, document.PreviousCertificateSerial, StringComparison.Ordinal);

    /// <summary>Son sertifika verilişi: <c>RenewedAt ?? EnrolledAt</c>.</summary>
    internal static DateTimeOffset LastIssuedAt(WorkerDocument document) => document.RenewedAt ?? document.EnrolledAt;

    /// <summary>
    /// <c>now − LastIssuedAt &lt; MinRenewInterval</c> ise true. Saat geri gittiyse (<c>now &lt; LastIssuedAt</c>) de true
    /// (fail-closed): yenileme, saat son verilişi 60 sn geçene dek reddedilir.
    /// </summary>
    internal static bool IsRenewTooSoon(WorkerDocument document, DateTimeOffset now) =>
        now - LastIssuedAt(document) < MinRenewInterval; // Saat geri gittiyse fark negatiftir ve aralıktan küçüktür.

    /// <summary>
    /// Seri kuralı (K-023): önceki seri <b>sunulan</b> seri, güncel seri yeni seri olur. Worker yenilemenin yanıtını
    /// kaybederse elindeki sertifika önceki seri olarak kalır ve onunla yeniden yenileyebilir; ardışık kayıplarda da.
    /// Güncel seriyle yapılan yenilemede eski önceki seri düşer. <see cref="WorkerDocument.RenewedAt"/> yenilemenin
    /// anı olur.
    /// </summary>
    internal static WorkerDocument Renewed(WorkerDocument document, string presentedSerial, string newSerial,
        DateTimeOffset notAfter, int maxSchemaVersion, DateTimeOffset renewedAt) => document with
        {
            RenewedAt = renewedAt,
            PreviousCertificateSerial = presentedSerial,
            CertificateSerial = newSerial,
            CertificateNotAfter = notAfter,
            MaxSchemaVersion = maxSchemaVersion,
        };

    // Önce seri, sonra aralık: bilinmeyen seri sıklıktan bağımsız olarak 403'tür.
    private static RenewDecision Decide(WorkerDocument document, string serial, DateTimeOffset now) =>
        !IsKnownSerial(document, serial) ? RenewDecision.Unknown
        : IsRenewTooSoon(document, now) ? RenewDecision.TooSoon
        : RenewDecision.Allowed;

    private static DocumentWrite Write(string environment, string workerId, WorkerDocument document) =>
        new(DocumentKinds.Worker, environment, workerId, DocumentKinds.CurrentVersion, document.ToJson());
}

/// <summary>Yenileme denetiminin sonucu: izinli, bilinmeyen Worker ya da seri (403), erken (429).</summary>
internal enum RenewDecision
{
    Allowed,
    Unknown,
    TooSoon,
}
