using AiConvertor.ControlPlane.Audit;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Security;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Sync;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Sync;

/// <summary>
/// İç protokolün kayıt ve yenileme uçları (docs/senkron-protokolu.md "Kayıt ve yenileme"): <c>POST enroll</c>
/// (sertifikasız, kayıt token'ıyla) ve <c>POST renew</c> (Worker sertifikasıyla). Sertifika yazma işleminden önce
/// üretilir; kayıt defteri, token'ın tüketimi ve audit tek bir yazma işleminde commit edilir.
/// </summary>
/// <remarks>
/// Başarısız kayıt denemesi depoya yazmaz ve yazma kilidini almaz: token yalnız okuma işleminde denetlenir. Ret
/// <see cref="SyncRejections"/>'a işlenir (metrik ve sınırlı log); log konusu token id'si ya da <c>malformed</c>'dır,
/// secret değildir. Biçim dışı, bilinmeyen, süresi dolmuş, kullanılmış ve secret'ı uyuşmayan token aynı 401'i alır.
/// </remarks>
internal sealed partial class EnrollmentEndpoints(
    IConfigStore store,
    InternalCa ca,
    WorkerRegistry registry,
    SyncRejections rejections,
    TimeProvider time,
    ILogger<EnrollmentEndpoints> logger)
{
    internal const string EnrollAction = "worker.enroll";
    internal const string RenewAction = "worker.renew";

    /// <summary>Biçimi bozuk token'ın ret logundaki konusu (token id'si okunamadı).</summary>
    internal const string MalformedSubject = "malformed";

    internal const string TokenActorPrefix = "enrollment_token:";
    internal const string WorkerActorPrefix = "worker:";

    /// <summary><c>POST /internal/sync/v1/enroll</c>; sertifika ve kayıt defteri denetimi yapılmaz.</summary>
    public InternalEndpoint Enroll => new(HttpMethods.Post, SyncProtocol.EnrollPath, RequiresWorker: false, EnrollAsync);

    /// <summary>
    /// <c>POST /internal/sync/v1/renew</c>; kayıt defterinde güncel ya da önceki seriyle bir Worker sertifikası ister.
    /// Süresi en çok <see cref="SyncProtocol.RenewGracePeriod"/> önce dolmuş sertifikayı da kabul eden tek uçtur (grace
    /// renew, K-023 eki).
    /// </summary>
    public InternalEndpoint Renew => new(HttpMethods.Post, SyncProtocol.RenewPath, RequiresWorker: true, RenewAsync,
        AllowsExpiredCertificate: true);

    /// <summary>
    /// Kayıt. Sıra: gövde (413, 400), token biçimi (401), okuma işleminde token belgesi (401), sertifika (400), yazma
    /// işleminde token'ın yeniden denetimi ve ortam (401), token'ın silinmesi, Worker belgesi ve audit; 200.
    /// </summary>
    internal async Task EnrollAsync(InternalRequest request)
    {
        var context = request.Http;
        var ct = context.RequestAborted;
        if (await SyncResponses.ReadBodyAsync(context, request.Endpoint.MaxRequestBodyBytes, rejections) is not { } body)
        {
            return;
        }

        if (!SyncJson.TryReadStrict(body.Span, SyncJsonContext.Default.EnrollRequest, out var enroll)
            || enroll.MaxSchemaVersion < 1
            || (enroll.WorkerName is not null && !ConfigNames.IsIdentifier(enroll.WorkerName)))
        {
            await SyncResponses.WriteErrorAsync(context, SyncErrorCodes.InvalidRequest);
            return;
        }

        if (!EnrollmentToken.TryParse(enroll.Token, out var token))
        {
            await RejectAsync(context, SyncErrorCodes.EnrollmentTokenInvalid, MalformedSubject);
            return;
        }

        var subject = "token " + token.Id;
        StoredDocument? stored;
        await using (var read = await store.BeginAsync(StoreAccess.Read, ct))
        {
            stored = await read.GetDocumentAsync(DocumentKinds.EnrollmentToken, "", token.Id, ct);
        }

        if (stored is null
            || EnrollmentTokenDocument.Read(stored, logger) is not { } document
            || !document.Accepts(token, time.GetUtcNow()))
        {
            await RejectAsync(context, SyncErrorCodes.EnrollmentTokenInvalid, subject);
            return;
        }

        var environment = document.Environment;
        var workerId = WorkloadIdentity.NewWorkerId();
        if (Issue(environment, workerId, enroll.CsrPem) is not { } issued)
        {
            await SyncResponses.WriteErrorAsync(context, SyncErrorCodes.InvalidRequest);
            return;
        }

        using var certificate = issued.Certificate;
        var name = document.WorkerName ?? enroll.WorkerName;
        var enrolled = false;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            // Okumadan sonra token kullanıldıysa, silindiyse ya da süresi dolduysa (eşzamanlı ikinci kullanım) ya da
            // ortam silindiyse kayıt reddedilir; işlem commit edilmeden geri alınır.
            var current = await transaction.GetDocumentAsync(DocumentKinds.EnrollmentToken, "", token.Id, ct);
            if (current is not null
                && current.Version == stored.Version
                && EnrollmentTokenDocument.Read(current, logger).Accepts(token, time.GetUtcNow())
                && await transaction.GetDocumentAsync(DocumentKinds.Environment, "", environment, ct) is not null)
            {
                if (!await transaction.TryDeleteDocumentAsync(DocumentKinds.EnrollmentToken, "", token.Id, current.Version, ct))
                {
                    throw new InvalidOperationException("The enrollment token could not be consumed.");
                }

                var worker = new WorkerDocument
                {
                    Name = name,
                    EnrolledAt = time.GetUtcNow(),
                    CertificateSerial = issued.SerialHex,
                    CertificateNotAfter = issued.NotAfter,
                    MaxSchemaVersion = enroll.MaxSchemaVersion,
                };
                if (!await WorkerRegistry.TryAddAsync(transaction, environment, workerId, worker, ct))
                {
                    throw new InvalidOperationException("The worker id is already registered.");
                }

                var details = new Dictionary<string, object?> { ["serial"] = issued.SerialHex };
                if (name is not null)
                {
                    details["name"] = name;
                }

                await AuditLog.AppendAsync(transaction, TokenActorPrefix + token.Id, EnrollAction,
                    Target(environment, workerId), details, ct);
                await transaction.CommitAsync(ct);
                enrolled = true;
            }
        }

        if (!enrolled)
        {
            await RejectAsync(context, SyncErrorCodes.EnrollmentTokenInvalid, subject);
            return;
        }

        LogEnrolled(logger, environment, workerId, token.Id);
        await SyncResponses.WriteJsonAsync(context, StatusCodes.Status200OK, new EnrollResponse
        {
            WorkerId = workerId,
            Environment = environment,
            CertificatePem = certificate.ExportCertificatePem(),
            CaCertificatePem = ca.CertificatePem,
            NotAfter = issued.NotAfter,
        }, SyncJsonContext.Default.EnrollResponse);
    }

    /// <summary>
    /// Yenileme. Yönlendirici sertifikayı, süresini ve kayıt defterini denetlemiştir. Sıra: okuma işleminde ön denetim
    /// (403, 429 en kısa yenileme aralığı), gövde (413, 400), sertifika (400), yazma işleminde kayıt defterinin ve
    /// aralığın yeniden denetimi (403, 429) ve seri kuralı, audit; 200.
    /// </summary>
    /// <remarks>
    /// Erken gelen yenileme gövdesi okunmadan, CSR işlenmeden ve yazma kilidi alınmadan reddedilir; ret depoya ve audit'e
    /// yazmaz, yalnız <see cref="SyncRejections"/>'a işlenir. Ele geçirilmiş bir Worker kimliği böylece yalnız eklenebilen
    /// audit'i ve depoyu sınırsız büyütemez, yazma kapısını tutamaz (5G-6). Grace renew'da (süresi dolmuş sertifika,
    /// <see cref="InternalRequest.ExpiredCertificate"/>) kurallar aynıdır; audit ayrıntısı ayrıca <c>"grace": true</c>
    /// taşır.
    /// </remarks>
    internal async Task RenewAsync(InternalRequest request)
    {
        var context = request.Http;
        var worker = request.Worker ?? throw new InvalidOperationException("The renew endpoint requires a worker.");
        var ct = context.RequestAborted;
        var precheck = await registry.CheckRenewAsync(worker, time.GetUtcNow(), ct);
        if (precheck != RenewDecision.Allowed)
        {
            await RejectRenewAsync(context, precheck, worker);
            return;
        }

        if (await SyncResponses.ReadBodyAsync(context, request.Endpoint.MaxRequestBodyBytes, rejections) is not { } body)
        {
            return;
        }

        if (!SyncJson.TryReadStrict(body.Span, SyncJsonContext.Default.RenewRequest, out var renew)
            || renew.MaxSchemaVersion < 1
            || Issue(worker.Environment, worker.WorkerId, renew.CsrPem) is not { } issued)
        {
            await SyncResponses.WriteErrorAsync(context, SyncErrorCodes.InvalidRequest);
            return;
        }

        using var certificate = issued.Certificate;
        RenewDecision decision;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            // Ön denetimden sonra Worker iptal edildiyse ya da sunulan seri düştüyse 403; ön denetimi birlikte geçen
            // eşzamanlı ikinci istek 429 alır. İkisinde de işlem commit edilmeden geri alınır.
            decision = await registry.TryRenewAsync(transaction, worker, issued.SerialHex, issued.NotAfter,
                renew.MaxSchemaVersion, time.GetUtcNow(), ct);
            if (decision == RenewDecision.Allowed)
            {
                var details = new Dictionary<string, object?> { ["serial"] = issued.SerialHex };
                if (request.ExpiredCertificate)
                {
                    details["grace"] = true;
                }

                await AuditLog.AppendAsync(transaction, WorkerActorPrefix + worker.WorkerId, RenewAction,
                    Target(worker.Environment, worker.WorkerId), details, ct);
                await transaction.CommitAsync(ct);
            }
        }

        if (decision != RenewDecision.Allowed)
        {
            await RejectRenewAsync(context, decision, worker);
            return;
        }

        await SyncResponses.WriteJsonAsync(context, StatusCodes.Status200OK, new RenewResponse
        {
            CertificatePem = certificate.ExportCertificatePem(),
            NotAfter = issued.NotAfter,
        }, SyncJsonContext.Default.RenewResponse);
    }

    /// <summary>Audit hedefi: <c>worker/&lt;ortam&gt;/&lt;id&gt;</c>.</summary>
    internal static string Target(string environment, string workerId) =>
        DocumentKinds.Worker + "/" + environment + "/" + workerId;

    // CSR'yi geçmeyen istek null alır (400 invalid_request); diğer istisnalar beklenmeyen hatadır (500).
    private IssuedCertificate? Issue(string environment, string workerId, string csrPem)
    {
        try
        {
            return ca.IssueWorkerCertificate(environment, workerId, csrPem);
        }
        catch (InternalCaException ex) when (string.Equals(ex.Code, InternalCaException.CsrInvalid, StringComparison.Ordinal))
        {
            return null;
        }
    }

    private Task RejectAsync(HttpContext context, string code, string? subject)
    {
        rejections.Record(code, context.Connection.RemoteIpAddress, subject);
        return SyncResponses.WriteErrorAsync(context, code);
    }

    // Unknown 403 worker_unknown, TooSoon 429 too_many_requests; ret logunun konusu iki durumda da Worker'dır.
    private Task RejectRenewAsync(HttpContext context, RenewDecision decision, WorkerIdentity worker) =>
        RejectAsync(context,
            decision == RenewDecision.TooSoon ? SyncErrorCodes.TooManyRequests : SyncErrorCodes.WorkerUnknown,
            SyncResponses.WorkerSubject(worker.Environment, worker.WorkerId));

    [LoggerMessage(Level = LogLevel.Information,
        Message = "Worker {Environment}/{WorkerId} enrolled with enrollment token {TokenId}.")]
    private static partial void LogEnrolled(ILogger logger, string environment, string workerId, string tokenId);
}
