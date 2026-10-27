using System.Text.Json;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Documents;

/// <summary>
/// Worker kayıt defteri belgesi (kind <see cref="DocumentKinds.Worker"/>, ortam Worker'ın ortamı, id Worker kimliği;
/// sürüm <see cref="DocumentKinds.CurrentVersion"/>; K-023). Belge varsa ve sunulan sertifikanın serisi
/// <see cref="CertificateSerial"/> ya da <see cref="PreviousCertificateSerial"/> ise Worker yetkilidir. İptal belgenin
/// silinmesidir. Seriler <c>X509Certificate2.SerialNumber</c> yazımıdır (büyük harf hex) ve ordinal karşılaştırılır.
/// </summary>
internal sealed record WorkerDocument
{
    /// <summary>Worker'ın görünen adı; kayıtta verilmediyse yoktur.</summary>
    public string? Name { get; init; }

    public required DateTimeOffset EnrolledAt { get; init; }

    /// <summary>
    /// Son başarılı yenilemenin anı (CP saati, TimeProvider). Kayıtta yazılmaz; bu alan eklenmeden önce yazılmış
    /// belgelerde de yoktur. Yoksa son sertifika verilişi <see cref="EnrolledAt"/>'tır.
    /// </summary>
    public DateTimeOffset? RenewedAt { get; init; }

    /// <summary>Güncel sertifikanın serisi.</summary>
    public required string CertificateSerial { get; init; }

    /// <summary>
    /// Yenilemeden önceki sertifikanın serisi: yanıtı kaybolan bir yenilemede Worker eski sertifikasıyla dışarıda
    /// kalmasın. İlk kayıtta yoktur.
    /// </summary>
    public string? PreviousCertificateSerial { get; init; }

    public required DateTimeOffset CertificateNotAfter { get; init; }

    /// <summary>Worker'ın desteklediği en yüksek snapshot şema sürümü (K-014).</summary>
    public required int MaxSchemaVersion { get; init; }

    public string ToJson() => JsonSerializer.Serialize(this, ControlPlaneJsonContext.Default.WorkerDocument);

    /// <summary>Belgeyi katı okur; sürüm farklıysa ya da JSON bozuksa fırlatır (fail-closed, istekte 500).</summary>
    public static WorkerDocument Read(StoredDocument document, ILogger logger)
    {
        DocumentKinds.EnsureSchemaVersion(document, DocumentKinds.CurrentVersion, logger);
        return JsonSerializer.Deserialize(document.Json, ControlPlaneJsonContext.Default.WorkerDocument)
            ?? throw new JsonException("The worker document is null.");
    }
}
