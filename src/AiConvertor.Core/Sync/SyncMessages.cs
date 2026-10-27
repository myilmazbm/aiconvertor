using System.Globalization;
using System.Text;

namespace AiConvertor.Core.Sync;

// İç protokolün yedi mesajı (docs/senkron-protokolu.md "Mesajlar"). JSON snake_case'tir, null alanlar yazılmaz.
// Sunucu SyncJsonContext.Default ile katı, istemci SyncJsonContext.Client ile gevşek okur.

/// <summary><c>POST enroll</c> isteği. <see cref="Token"/> secret taşır; <c>ToString()</c> onu yazmaz.</summary>
public sealed record EnrollRequest
{
    public required string Token { get; init; }

    public required string CsrPem { get; init; }

    public string? WorkerName { get; init; }

    public required int MaxSchemaVersion { get; init; }

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append(CultureInfo.InvariantCulture,
            $"Token = ***, WorkerName = {WorkerName}, MaxSchemaVersion = {MaxSchemaVersion}");
        return true;
    }
}

/// <summary><c>enroll</c> yanıtı: Worker kimliği, ortamı, Worker sertifikası ve iç CA sertifikası (PEM).</summary>
public sealed record EnrollResponse
{
    public required string WorkerId { get; init; }

    public required string Environment { get; init; }

    public required string CertificatePem { get; init; }

    public required string CaCertificatePem { get; init; }

    public required DateTimeOffset NotAfter { get; init; }
}

/// <summary><c>POST renew</c> isteği; geçerli Worker sertifikasıyla kurulan kanaldan gönderilir.</summary>
public sealed record RenewRequest
{
    public required string CsrPem { get; init; }

    public required int MaxSchemaVersion { get; init; }
}

/// <summary><c>renew</c> yanıtı.</summary>
public sealed record RenewResponse
{
    public required string CertificatePem { get; init; }

    public required DateTimeOffset NotAfter { get; init; }
}

/// <summary>
/// Olay akışının ve uzun yoklamanın bir satırı. Olay yalnız revizyon, kimlik nesli ya da izleme komutunu taşır;
/// <c>etag</c> alanı yoktur (snapshot'ın ETag'i <c>"&lt;rev&gt;"</c>'dir).
/// </summary>
public sealed record SyncEvent
{
    /// <summary><see cref="SyncEventTypes"/> değerlerinden biri; Agent bilinmeyen türü yok sayar.</summary>
    public required string Type { get; init; }

    public long? Revision { get; init; }

    /// <summary><c>identity</c> olayında ortamın güncel kimlik nesli.</summary>
    public long? Generation { get; init; }

    /// <summary><c>tracing</c> olayında ortamın izleme oturumu (≥ 0); yalnız değişim belirtecidir.</summary>
    public long? TracingId { get; init; }

    /// <summary><c>tracing</c> olayında proxy süzgeci; yoksa bütün proxy'ler izlenir.</summary>
    public string? ProxyId { get; init; }

    /// <summary>
    /// <c>tracing</c> olayında oturumun kalan süresi (sn, 0–<see cref="SyncProtocol.MaxTracingSeconds"/>); 0 izlemeyi
    /// kapatır.
    /// </summary>
    public int? TracingSeconds { get; init; }
}

/// <summary><see cref="SyncEvent.Type"/> değerleri.</summary>
public static class SyncEventTypes
{
    public const string Revision = "revision";
    public const string Heartbeat = "heartbeat";
    public const string Identity = "identity";

    /// <summary>İzleme komutu (K-036 (e)): <c>tracing_id</c>, isteğe bağlı <c>proxy_id</c> ve <c>tracing_seconds</c>.</summary>
    public const string Tracing = "tracing";
}

/// <summary>
/// <c>POST report</c> gövdesi: uygulanan ve reddedilen revizyon, ret kodu, desteklenen en yüksek şema sürümü ve
/// uygulanan ya da reddedilen kimlik nesli. <see cref="RejectedCode"/> <c>ConfigErrorCodes</c>'tan ya da
/// <see cref="SyncRejectCodes"/>'tandır; <see cref="RejectedIdentityCode"/> <see cref="IdentitySetRejectCodes"/>'tandır.
/// </summary>
/// <remarks>
/// Kimlik alanları isteğe bağlıdır (K-004): önce kontrol düzlemi yükseltilir; alanları göndermeyen eski Agent'ın raporu
/// katı okumada da geçer.
/// </remarks>
public sealed record WorkerReport
{
    public long? AppliedRevision { get; init; }

    public long? RejectedRevision { get; init; }

    public string? RejectedCode { get; init; }

    public required int MaxSchemaVersion { get; init; }

    public long? AppliedIdentityGeneration { get; init; }

    public long? RejectedIdentityGeneration { get; init; }

    public string? RejectedIdentityCode { get; init; }
}

/// <summary>İç protokolün hata yanıtı gövdesi; kod <see cref="SyncErrorCodes"/>'tandır.</summary>
public sealed record SyncError
{
    public required string Code { get; init; }
}
