using System.Text;

namespace AiConvertor.Api.Contracts.Workers;

/// <summary><c>POST /v1/environments/{environment}/enrollment-tokens</c> gövdesi; <c>{}</c> geçerlidir.</summary>
public sealed record EnrollmentTokenRequest
{
    /// <summary>Token'ın ömrü (saniye), <see cref="EnrollmentTokenLimits"/> aralığında; null ise varsayılan.</summary>
    public int? TtlSeconds { get; init; }

    /// <summary>Token'la kayıt olacak Worker'ın görünen adı.</summary>
    public string? WorkerName { get; init; }
}

/// <summary>Üretilen kayıt token'ı; <see cref="Token"/> yalnız bu yanıtta bir kez gösterilir.</summary>
public sealed record EnrollmentTokenResponse
{
    /// <summary>Token kimliği (16 küçük harf hex); gizli değildir.</summary>
    public required string Id { get; init; }

    public required string Environment { get; init; }

    /// <summary>Kayıt token'ı metni (<c>aic1.&lt;id&gt;.&lt;secret&gt;.&lt;pin&gt;</c>); secret taşır.</summary>
    public required string Token { get; init; }

    public required DateTimeOffset ExpiresAt { get; init; }

    public string? WorkerName { get; init; }

    // Token secret taşır: bir log satırı ya da istisna mesajı kaydı biçimlendirse de sızmaz.
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Id = ").Append(Id).Append(", Environment = ").Append(Environment)
            .Append(", WorkerName = ").Append(WorkerName);
        return true;
    }
}

/// <summary><c>GET /v1/environments/{environment}/workers</c> listesindeki bir Worker ve durumu (MR-14).</summary>
public sealed record WorkerSummary
{
    /// <summary>Kayıtta atanan Worker kimliği.</summary>
    public required string Id { get; init; }

    public required string Environment { get; init; }

    public string? Name { get; init; }

    /// <summary><see cref="WorkerStatuses"/> değerlerinden biri.</summary>
    public required string Status { get; init; }

    /// <summary><see cref="WorkerStatusReasons"/> değerleri, o sırayla; <c>in_sync</c>'te boş.</summary>
    public required IReadOnlyList<string> Reasons { get; init; }

    /// <summary>Worker'ın son raporundaki etkin revizyon; rapor yoksa null.</summary>
    public long? AppliedRevision { get; init; }

    /// <summary>Ortamın etkin revizyonu; revizyon yoksa 0.</summary>
    public required long TargetRevision { get; init; }

    public long? RejectedRevision { get; init; }

    public string? RejectedCode { get; init; }

    public DateTimeOffset? LastSeenAt { get; init; }

    /// <summary>Worker'ın son raporundaki bağlantının uzak IP'si (metin).</summary>
    public string? Address { get; init; }

    public required DateTimeOffset EnrolledAt { get; init; }

    /// <summary>Worker sertifikasının bitiş anı.</summary>
    public required DateTimeOffset CertificateNotAfter { get; init; }
}

/// <summary>Bir Worker'ın bir revizyondaki dağıtım sonucu (FR-12.5).</summary>
public sealed record WorkerDeploymentResult
{
    public required string WorkerId { get; init; }

    public string? Name { get; init; }

    /// <summary><see cref="WorkerDeploymentResults"/> değerlerinden biri.</summary>
    public required string Result { get; init; }

    /// <summary><c>rejected</c>'te reddin kodu.</summary>
    public string? Code { get; init; }

    /// <summary>Worker'ın son raporunun alındığı an.</summary>
    public DateTimeOffset? ReportedAt { get; init; }

    /// <summary>Worker'ın son raporundaki bağlantının uzak IP'si (metin).</summary>
    public string? Address { get; init; }

    /// <summary>
    /// Revizyonun <c>created_at</c> anından, kontrol düzleminin bu Worker'dan <c>applied_revision == revision</c>
    /// içeren ilk raporu aldığı ana kadar geçen süre (ms, ≥ 0). Worker revizyonu henüz uygulamadıysa ya da daha yeni bir
    /// revizyondaysa null.
    /// </summary>
    public long? DurationMs { get; init; }
}

/// <summary><c>GET /v1/environments/{environment}/revisions/{revision}/workers</c> yanıtı.</summary>
public sealed record RevisionWorkerResults
{
    public required string Environment { get; init; }

    public required long Revision { get; init; }

    /// <summary>Toplu sonuç: <see cref="WorkerDeploymentStatuses.Of"/>.</summary>
    public required string Status { get; init; }

    public required IReadOnlyList<WorkerDeploymentResult> Workers { get; init; }
}
