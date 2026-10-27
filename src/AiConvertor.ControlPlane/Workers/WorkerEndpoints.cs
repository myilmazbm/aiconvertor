using System.Globalization;
using System.Text.Json;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Common;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.Api.Contracts.Problems;
using AiConvertor.Api.Contracts.Workers;
using AiConvertor.ControlPlane.Access;
using AiConvertor.ControlPlane.Audit;
using AiConvertor.ControlPlane.Configuration;
using AiConvertor.ControlPlane.Consumers;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Http;
using AiConvertor.ControlPlane.Security;
using AiConvertor.ControlPlane.Sync;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Sync;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Workers;

/// <summary>
/// Worker'ların <c>/v1</c> uçları (MR-14): kayıt token'ı üretimi ve Worker iptali (docs/yonetim-api.md "Worker kaydı";
/// ikisi de <c>admin</c>), Worker listesi ve revizyon bazında Worker sonucu ("Worker durumu ve dağıtım sonucu";
/// <c>viewer</c>, FR-12.5). Token metni yalnız üretim yanıtındadır; depoda, logda ve audit'te token ve secret yoktur.
/// Kaydın ve yenilemenin kendisi iç protokoldedir (<see cref="EnrollmentEndpoints"/>). Durumlar bellek içi
/// <see cref="WorkerStatusTracker"/>'tan gelir.
/// </summary>
internal sealed class WorkerEndpoints(
    IConfigStore store,
    InternalCa ca,
    EnvironmentRevisions revisions,
    WorkerStatusTracker tracker,
    TimeProvider time,
    ILogger<WorkerEndpoints> logger)
{
    internal const string TokenCreateAction = "enrollment_token.create";
    internal const string RevokeAction = "worker.revoke";

    /// <summary>Token id'si çakışırsa (<c>TryInsert</c> false) token en çok bu kadar kez yeniden üretilir; sonra 500.</summary>
    internal const int MaxIdRetries = 3;

    internal const string TtlMessage = "ttl_seconds must be between 60 and 900.";
    internal const string WorkerNameMessage = "worker_name must be 1-64 characters of a-z, 0-9 or '-'.";

    private const string EnvironmentKey = "environment";
    private const string IdKey = "id";
    private const string RevisionKey = "revision";

    // Audit details'teki zaman UTC ISO 8601'dir ve `Z` ile biter (audit `at` alanı gibi); kesir yoksa yazılmaz. Kanonik
    // JSON yazıcısı `+` karakterini kaçırdığı için `+00:00` biçimi kullanılmaz.
    private const string TimeFormat = "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'";

    public static void Map(RouteGroupBuilder v1)
    {
        ArgumentNullException.ThrowIfNull(v1);
        v1.MapPost("/environments/{environment}/enrollment-tokens", context => Resolve(context).CreateTokenAsync(context))
            .RequireAdmin();
        v1.MapDelete("/environments/{environment}/workers/{id}", context => Resolve(context).RevokeAsync(context))
            .RequireAdmin();
        v1.MapGet("/environments/{environment}/workers", context => Resolve(context).ListWorkersAsync(context));
        v1.MapGet("/environments/{environment}/revisions/{revision}/workers",
            context => Resolve(context).ListRevisionWorkersAsync(context));
    }

    /// <summary>
    /// Kayıt token'ı üretir. Sıra: gövde (415, 413, 400), alan kuralları (422), yazma işleminde ortam (404). Aynı işlemde
    /// süresi dolmuş bütün token belgeleri silinir; token belgesi ve audit satırı birlikte commit edilir.
    /// </summary>
    internal async Task CreateTokenAsync(HttpContext context)
    {
        var environment = RouteValue(context, EnvironmentKey);
        var request = await ManagementRequest.ReadDtoAsync(context, ManagementJsonContext.Default.EnrollmentTokenRequest);
        if (Check(request) is { Count: > 0 } errors)
        {
            throw new ManagementProblemException(ManagementErrors.ValidationFailed, errors);
        }

        var actor = context.User.FindFirst(AccessClaims.Actor)?.Value
            ?? throw new InvalidOperationException("The caller has no actor claim.");
        var lifetime = TimeSpan.FromSeconds(request.TtlSeconds ?? EnrollmentTokenLimits.DefaultTtlSeconds);
        var ct = context.RequestAborted;
        EnrollmentTokenResponse response;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            if (await transaction.GetDocumentAsync(DocumentKinds.Environment, "", environment, ct) is null)
            {
                throw new ManagementProblemException(ManagementErrors.NotFound);
            }

            var now = time.GetUtcNow();
            await DeleteExpiredAsync(transaction, now, ct);

            var expiresAt = now + lifetime;
            var pin = ca.CertificateSha256;
            var (token, text) = await InsertTokenAsync(transaction, () => (EnrollmentToken.Create(pin, out var t), t),
                environment, expiresAt, request.WorkerName, actor, ct);
            var details = new Dictionary<string, object?>
            {
                ["environment"] = environment,
                ["expires_at"] = expiresAt.UtcDateTime.ToString(TimeFormat, CultureInfo.InvariantCulture),
            };
            if (request.WorkerName is { } name)
            {
                details["worker_name"] = name;
            }

            await AuditLog.AppendAsync(transaction, context, TokenCreateAction, DocumentKinds.EnrollmentToken + "/" + token.Id,
                details, ct);
            await transaction.CommitAsync(ct);
            response = new EnrollmentTokenResponse
            {
                Id = token.Id,
                Environment = environment,
                Token = text,
                ExpiresAt = expiresAt,
                WorkerName = request.WorkerName,
            };
        }

        // Token'ın adreslenebilir bir kaynağı yoktur (listeleme ve iptal M8'de); bu yüzden Location yazılmaz.
        await ResourceResponses.WriteAsync(context, StatusCodes.Status201Created, null,
            JsonSerializer.SerializeToUtf8Bytes(response, ManagementJsonContext.Default.EnrollmentTokenResponse));
    }

    /// <summary>
    /// Worker'ı iptal eder: kayıt defteri belgesi silinir ve <c>worker.revoke</c> aynı işlemde yazılır. Ortam ya da
    /// Worker yoksa 404. ETag istenmez. Sertifikanın sonraki her iç isteği 403 <c>worker_unknown</c> alır.
    /// </summary>
    internal async Task RevokeAsync(HttpContext context)
    {
        var environment = RouteValue(context, EnvironmentKey);
        var id = RouteValue(context, IdKey);
        var ct = context.RequestAborted;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            if (await transaction.GetDocumentAsync(DocumentKinds.Environment, "", environment, ct) is null
                || !await WorkerRegistry.TryRemoveAsync(transaction, environment, id, ct))
            {
                throw new ManagementProblemException(ManagementErrors.NotFound);
            }

            await AuditLog.AppendAsync(transaction, context, RevokeAction,
                DocumentKinds.Worker + "/" + environment + "/" + id, null, ct);
            await transaction.CommitAsync(ct);
        }

        tracker.Remove(environment, id);
        context.Response.StatusCode = StatusCodes.Status204NoContent;
    }

    /// <summary>
    /// Ortamın Worker'ları ve durumları: kayıt defteri belgeleri, izleyicideki son rapor, etkin revizyon ve kimlik nesli
    /// (ikisi aynı okuma işleminde). Sıra id'ye göre ordinaldir. Ortam yoksa 404 ERR-603.
    /// </summary>
    internal async Task ListWorkersAsync(HttpContext context)
    {
        var environment = RouteValue(context, EnvironmentKey);
        var ct = context.RequestAborted;
        long active;
        long identity;
        IReadOnlyList<StoredDocument> documents;
        await using (var read = await store.BeginAsync(StoreAccess.Read, ct))
        {
            await EnsureEnvironmentAsync(read, environment, ct);
            active = await revisions.GetActiveAsync(read, environment, ct);
            identity = await IdentityGenerations.ReadAsync(read, environment, ct);
            documents = await read.ListDocumentsAsync(DocumentKinds.Worker, environment, ct);
        }

        var now = time.GetUtcNow();
        var items = new List<WorkerSummary>(documents.Count);
        foreach (var stored in documents.OrderBy(d => d.Id, StringComparer.Ordinal))
        {
            var document = WorkerDocument.Read(stored, logger);
            var state = tracker.Get(environment, stored.Id);
            var (status, reasons) = WorkerStatusTracker.Evaluate(state, active, identity, now);
            items.Add(new WorkerSummary
            {
                Id = stored.Id,
                Environment = environment,
                Name = document.Name,
                Status = status,
                Reasons = reasons,
                AppliedRevision = state?.Applied,
                TargetRevision = active,
                RejectedRevision = state?.Rejected,
                RejectedCode = state?.Code,
                LastSeenAt = state?.LastSeen,
                Address = state?.Address,
                EnrolledAt = document.EnrolledAt,
                CertificateNotAfter = document.CertificateNotAfter,
            });
        }

        await ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, null, JsonSerializer.SerializeToUtf8Bytes(
            new ResourceList<WorkerSummary> { Items = items }, ManagementJsonContext.Default.ResourceListWorkerSummary));
    }

    /// <summary>
    /// Revizyonun Worker bazında sonucu ve toplu sonucu (FR-12.5). Ortam yoksa, revizyon ondalık tam sayı değilse, bu
    /// enkarnasyonun [<c>first_revision</c>, etkin] aralığında değilse ya da kaydı yoksa 404 ERR-603.
    /// </summary>
    internal async Task ListRevisionWorkersAsync(HttpContext context)
    {
        var environment = RouteValue(context, EnvironmentKey);
        var ct = context.RequestAborted;
        RevisionSummaryRecord summary;
        IReadOnlyList<StoredDocument> documents;
        await using (var read = await store.BeginAsync(StoreAccess.Read, ct))
        {
            await EnsureEnvironmentAsync(read, environment, ct);
            var first = await revisions.GetFirstRevisionAsync(read, environment, ct);
            var active = await revisions.GetActiveAsync(read, environment, ct);
            if (!long.TryParse(RouteValue(context, RevisionKey), NumberStyles.None, CultureInfo.InvariantCulture,
                    out var revision)
                || first is null || active == 0 || revision < first || revision > active)
            {
                throw new ManagementProblemException(ManagementErrors.NotFound);
            }

            // Özet içeriği okumaz; yalnız created_at gerekir. Aralıktaki revizyon silinmiş ya da budanmış olabilir (FR-12.3).
            summary = (await read.ListRevisionSummariesAsync(environment, revision,
                    revision == long.MaxValue ? null : revision + 1, 1, ct)).SingleOrDefault()
                ?? throw new ManagementProblemException(ManagementErrors.NotFound);
            documents = await read.ListDocumentsAsync(DocumentKinds.Worker, environment, ct);
        }

        var workers = new List<WorkerDeploymentResult>(documents.Count);
        foreach (var stored in documents.OrderBy(d => d.Id, StringComparer.Ordinal))
        {
            var document = WorkerDocument.Read(stored, logger);
            workers.Add(Result(stored.Id, document.Name, tracker.Get(environment, stored.Id), summary.Revision,
                summary.CreatedAt));
        }

        var body = new RevisionWorkerResults
        {
            Environment = environment,
            Revision = summary.Revision,
            Status = WorkerDeploymentStatuses.Of(workers),
            Workers = workers,
        };
        await ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, null,
            JsonSerializer.SerializeToUtf8Bytes(body, ManagementJsonContext.Default.RevisionWorkerResults));
    }

    /// <summary>
    /// Bir Worker'ın revizyondaki sonucu: uygulanan ≥ revizyon ise <c>applied</c>, reddedilen = revizyon ise
    /// <c>rejected</c> (kodla), aksi <c>pending</c>. Süre yalnız uygulanan = revizyon iken doludur:
    /// <c>applied_since − created_at</c> (ms, en az 0).
    /// </summary>
    internal static WorkerDeploymentResult Result(string workerId, string? name, WorkerReportState? state, long revision,
        DateTimeOffset createdAt)
    {
        var result = state?.Applied >= revision ? WorkerDeploymentResults.Applied
            : state?.Rejected == revision ? WorkerDeploymentResults.Rejected
            : WorkerDeploymentResults.Pending;
        long? duration = state is { AppliedSince: { } since } && state.Applied == revision
            ? Math.Max(0L, (long)(since - createdAt).TotalMilliseconds)
            : null;
        return new WorkerDeploymentResult
        {
            WorkerId = workerId,
            Name = name,
            Result = result,
            Code = string.Equals(result, WorkerDeploymentResults.Rejected, StringComparison.Ordinal) ? state?.Code : null,
            ReportedAt = state?.LastSeen,
            Address = state?.Address,
            DurationMs = duration,
        };
    }

    /// <summary>Alan kuralları; hatalar bu sırayla: <c>$.ttl_seconds</c>, <c>$.worker_name</c>.</summary>
    internal static List<ProblemError> Check(EnrollmentTokenRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var errors = new List<ProblemError>(2);
        if (request.TtlSeconds is < EnrollmentTokenLimits.MinTtlSeconds or > EnrollmentTokenLimits.MaxTtlSeconds)
        {
            errors.Add(new ProblemError { Path = "$.ttl_seconds", Code = ConfigErrorCodes.OutOfRange, Message = TtlMessage });
        }

        if (request.WorkerName is not null && !ConfigNames.IsIdentifier(request.WorkerName))
        {
            errors.Add(new ProblemError
            {
                Path = "$.worker_name",
                Code = ConfigErrorCodes.InvalidValue,
                Message = WorkerNameMessage,
            });
        }

        return errors;
    }

    /// <summary>
    /// Token'ı üretir ve belgesini ekler. Id çakışmasında (<c>TryInsert</c> false) en çok <see cref="MaxIdRetries"/> kez
    /// yeniden üretir; hepsi çakışırsa <see cref="InvalidOperationException"/> (500 ERR-600). Üretici testte
    /// değiştirilir.
    /// </summary>
    internal static async Task<(EnrollmentToken Token, string Text)> InsertTokenAsync(IConfigTransaction transaction,
        Func<(EnrollmentToken Token, string Text)> create, string environment, DateTimeOffset expiresAt, string? workerName,
        string createdBy, CancellationToken ct)
    {
        for (var attempt = 0; ; attempt++)
        {
            var (token, text) = create();
            var document = EnrollmentTokenDocument.Create(token, environment, expiresAt, workerName, createdBy);
            if (await transaction.TryInsertDocumentAsync(new DocumentWrite(
                    DocumentKinds.EnrollmentToken, "", token.Id, DocumentKinds.CurrentVersion, document.ToJson()), ct))
            {
                return (token, text);
            }

            if (attempt == MaxIdRetries)
            {
                throw new InvalidOperationException("No unique enrollment token id could be allocated.");
            }
        }
    }

    // Süresi dolan token hiçbir kayıtta kabul edilmez; silinmesi depoyu üretim hızıyla sınırlı tutar.
    private async Task DeleteExpiredAsync(IConfigTransaction transaction, DateTimeOffset now, CancellationToken ct)
    {
        foreach (var stored in await transaction.ListDocumentsAsync(DocumentKinds.EnrollmentToken, "", ct))
        {
            if (EnrollmentTokenDocument.Read(stored, logger).ExpiresAt <= now)
            {
                await transaction.TryDeleteDocumentAsync(DocumentKinds.EnrollmentToken, "", stored.Id, stored.Version, ct);
            }
        }
    }

    private static async Task EnsureEnvironmentAsync(IConfigTransaction transaction, string environment,
        CancellationToken ct)
    {
        if (await transaction.GetDocumentAsync(DocumentKinds.Environment, "", environment, ct) is null)
        {
            throw new ManagementProblemException(ManagementErrors.NotFound);
        }
    }

    // Yol parametresi ad kuralına göre denetlenmez; belge yoksa 404 döner. Boş değer hiçbir belgenin anahtarı değildir.
    private static string RouteValue(HttpContext context, string key) =>
        context.Request.RouteValues[key] is string { Length: > 0 } value
            ? value
            : throw new ManagementProblemException(ManagementErrors.NotFound);

    private static WorkerEndpoints Resolve(HttpContext context) =>
        context.RequestServices.GetRequiredService<WorkerEndpoints>();
}
