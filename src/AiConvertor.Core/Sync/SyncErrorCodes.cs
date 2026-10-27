using System.Collections.Frozen;

namespace AiConvertor.Core.Sync;

/// <summary>
/// İç senkron protokolünün hata kodları ve HTTP durumları (docs/senkron-protokolu.md "Hata ve ret kodları"). Bunlar
/// ERR kodu değildir; ERR kataloğuna girmez. Yanıt gövdesi <see cref="SyncError"/>'dır.
/// </summary>
public static class SyncErrorCodes
{
    public const string InvalidRequest = "invalid_request";
    public const string Http2Required = "http2_required";
    public const string ClientCertificateRequired = "client_certificate_required";
    public const string ClientCertificateExpired = "client_certificate_expired";
    public const string EnrollmentTokenInvalid = "enrollment_token_invalid";
    public const string WorkerUnknown = "worker_unknown";
    public const string NotFound = "not_found";
    public const string RevisionNotFound = "revision_not_found";
    public const string MethodNotAllowed = "method_not_allowed";
    public const string SchemaVersionUnsupported = "schema_version_unsupported";
    public const string PayloadTooLarge = "payload_too_large";

    // Uca özgü değildir: iç uçlardaki her sıklık sınırı bu kodu kullanır; hangi uçta, hangi kuralla döndüğü uç belgesindedir.
    public const string TooManyRequests = "too_many_requests";
    public const string InternalError = "internal_error";

    // Log alım ucunun deposu açılamadı, dolu ya da meşgul (K-036 (d)); Agent batch'i geri çekilerek yeniden gönderir.
    public const string LogStoreUnavailable = "log_store_unavailable";

    // Statik başlatıcılar metin sırasıyla çalışır; All ve StatusCodes bu tablodan türetilir, iki yerde yazılmaz.
    private static readonly (string Code, int Status)[] Definitions =
    [
        (InvalidRequest, 400),
        (Http2Required, 400),
        (ClientCertificateRequired, 401),
        (ClientCertificateExpired, 401),
        (EnrollmentTokenInvalid, 401),
        (WorkerUnknown, 403),
        (NotFound, 404),
        (RevisionNotFound, 404),
        (MethodNotAllowed, 405),
        (SchemaVersionUnsupported, 409),
        (PayloadTooLarge, 413),
        (TooManyRequests, 429),
        (InternalError, 500),
        (LogStoreUnavailable, 503),
    ];

    /// <summary>Tüm kodlar, belgedeki sırayla.</summary>
    public static IReadOnlyList<string> All { get; } = Array.AsReadOnly(Array.ConvertAll(Definitions, d => d.Code));

    /// <summary>Her kodun HTTP durumu (ordinal anahtar).</summary>
    public static IReadOnlyDictionary<string, int> StatusCodes { get; } =
        Definitions.ToFrozenDictionary(d => d.Code, d => d.Status, StringComparer.Ordinal);
}

/// <summary>
/// Agent'ın rapordaki <c>rejected_code</c> alanına yazdığı, <c>ConfigErrorCodes</c> dışındaki kodlar. Diğer ret
/// kodları doğrulamanın ilk hatasının ya da açılmış boyut aşımının (<c>snapshot_too_large</c>) kodudur.
/// </summary>
public static class SyncRejectCodes
{
    /// <summary>Snapshot'ın revizyonu bildirilen revizyon değil ya da ortamı Worker'ın ortamı değil.</summary>
    public const string SnapshotMismatch = "snapshot_mismatch";

    public static IReadOnlyList<string> All { get; } = [SnapshotMismatch];
}
