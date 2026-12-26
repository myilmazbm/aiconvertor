using System.Globalization;
using System.Text.Json;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Common;
using AiConvertor.Api.Contracts.Deployments;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.Api.Contracts.Problems;
using AiConvertor.ControlPlane.Access;
using AiConvertor.ControlPlane.Audit;
using AiConvertor.ControlPlane.Configuration;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Hosting;
using AiConvertor.ControlPlane.Http;
using AiConvertor.Core.Configuration;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;

namespace AiConvertor.ControlPlane.Deployment;

/// <summary>
/// Dağıtım uçları (docs/yonetim-api.md "Dağıtım ve revizyonlar"; FR-12): etkin dağıtım, rota çakışmaları (FR-1.3), dağıtım
/// işlemi, revizyon geçmişi, revizyon silme ve keep işareti (FR-12.3, FR-12.4). Dağıtım işleminin kendisi
/// <see cref="DeploymentService"/>'tedir; bu sınıf ortamı, gövdeyi, alan kurallarını ve sorgu parametrelerini denetler.
/// Revizyon snapshot'ının dışa aktarımı (<c>admin</c>) <see cref="RevisionSnapshotExport"/>'tadır.
/// </summary>
internal sealed class DeploymentEndpoints(
    IConfigStore store,
    EnvironmentRevisions revisions,
    DeploymentService deployments,
    RevisionCodec codec,
    ActiveRevisionGate conflictGate,
    ControlPlaneOptions options,
    ILogger<DeploymentEndpoints> logger)
{
    internal const string DeleteRevisionAction = "revision.delete";
    internal const string KeepRevisionAction = "revision.keep";
    internal const string RevisionActiveMessage = "The active revision cannot be deleted.";
    internal const string RevisionKeptMessage = "A revision marked keep cannot be deleted; clear keep first.";

    internal const int MaxDescriptionLength = 500;
    internal const int DefaultLimit = 20;
    internal const int MaxLimit = 100;

    internal const string ActionMessage = "action must be one of deploy, undeploy, redeploy or rollback.";
    internal const string ProxyIdRequiredMessage = "proxy_id is required for deploy and undeploy.";
    internal const string ProxyIdFormatMessage = "proxy_id must be 1-64 characters of a-z, 0-9 or '-'.";
    internal const string ProxyIdNotAllowedMessage = "proxy_id is only valid for deploy and undeploy.";
    internal const string ProxyVersionNotAllowedMessage = "proxy_version is only valid for deploy.";
    internal const string TargetRevisionNotAllowedMessage = "target_revision is only valid for rollback.";
    internal const string DescriptionLengthMessage = "description must be at most 500 characters.";
    internal const string DescriptionTextMessage = "description must not contain control characters or unpaired surrogates.";
    internal const string ExpectedRevisionRequiredMessage = "expected_revision is required.";
    internal const string ExpectedRevisionNegativeMessage = "expected_revision must not be negative.";
    internal const string LimitNumberMessage = "limit must be an integer.";
    internal const string LimitRangeMessage = "limit must be between 1 and 100.";
    internal const string BeforeNumberMessage = "before must be an integer.";
    internal const string BeforeRangeMessage = "before must be at least 1.";

    private const string RouteKey = "environment";
    private const string RevisionKey = "revision";
    private const string RevisionPath = "route.revision";
    private const string LimitKey = "limit";
    private const string BeforeKey = "before";

    public static void Map(RouteGroupBuilder v1)
    {
        ArgumentNullException.ThrowIfNull(v1);
        v1.MapGet("/environments/{environment}/deployment", context => Resolve(context).GetDeploymentAsync(context));
        v1.MapPost("/environments/{environment}/deployments", context => Resolve(context).DeployAsync(context));
        v1.MapGet("/environments/{environment}/revisions", context => Resolve(context).ListRevisionsAsync(context));
        v1.MapGet("/environments/{environment}/revisions/{revision}/snapshot",
                context => context.RequestServices.GetRequiredService<RevisionSnapshotExport>().ExportAsync(context))
            .RequireAdmin();
        v1.MapDelete("/environments/{environment}/revisions/{revision}",
            context => Resolve(context).DeleteRevisionAsync(context));
        v1.MapPut("/environments/{environment}/revisions/{revision}/keep",
            context => Resolve(context).SetRevisionKeepAsync(context));
        v1.MapGet("/environments/{environment}/route-conflicts",
            context => Resolve(context).GetRouteConflictsAsync(context));
    }

    /// <summary>
    /// Etkin dağıtım: proxy'ler etkin manifest sırasıyla, ayrıntıları dağıtım belgelerinden. Etkin revizyon yoksa
    /// <c>revision</c> 0 ve boş liste döner. Erişim adresi şablonu varsa ortamın adresi ve her proxy'nin adresi
    /// (adres + taban yolu) yazılır.
    /// </summary>
    internal async Task GetDeploymentAsync(HttpContext context)
    {
        var environment = RouteEnvironment(context);
        var ct = context.RequestAborted;
        var accessUrl = options.AccessUrl(environment);
        var proxies = new List<DeployedProxy>();
        long active;
        await using (var transaction = await store.BeginAsync(StoreAccess.Read, ct))
        {
            await DeploymentService.EnsureEnvironmentAsync(transaction, environment, ct);
            active = await revisions.GetActiveAsync(transaction, environment, ct);
            if (active > 0)
            {
                var record = await transaction.GetRevisionRecordAsync(environment, active, ct)
                    ?? throw new InvalidOperationException("The active revision record does not exist.");
                foreach (var entry in RevisionManifestEntry.Read(record.Manifest))
                {
                    // Etkin revizyondaki her proxy'nin kaydı dağıtımla aynı işlemde yazılır; yokluğu tutarsız bir depodur.
                    var stored = await transaction.GetDocumentAsync(DocumentKinds.Deployment, environment, entry.Id, ct)
                        ?? throw new InvalidOperationException("A deployed proxy has no deployment document.");
                    var document = DeploymentDocument.Read(stored, logger);
                    proxies.Add(new DeployedProxy
                    {
                        Id = entry.Id,
                        Name = document.Name,
                        BasePath = document.BasePath,
                        ProxyVersion = document.ProxyVersion,
                        DeployedAt = document.DeployedAt,
                        DeployedBy = document.DeployedBy,

                        // Taban yolu '/' ile başlar ve adresin sonunda '/' yoktur; '/' taban yolunda adres '/' ile biter.
                        Url = accessUrl is null ? null : accessUrl + document.BasePath,
                    });
                }
            }
        }

        var body = JsonSerializer.SerializeToUtf8Bytes(
            new EnvironmentDeployment
            {
                Environment = environment,
                Revision = active,
                Proxies = proxies,
                AccessUrl = accessUrl,
            },
            ManagementJsonContext.Default.EnvironmentDeployment);
        await ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, null, body);
    }

    /// <summary>
    /// Etkin revizyonun rota çakışmaları (K-040 (h), (i); <c>viewer</c>, audit yazılmaz). Değişkenler revizyonun kendi
    /// değerleriyle çözülür. Etkin revizyon yoksa <c>revision</c> 0 ve boş liste döner. İçeriği okunamayan ya da
    /// çözülemeyen revizyon 500 ERR-600 alır: boş liste "çakışma yok" demektir (fail-closed). Aynı anda tek hesap yürür
    /// (<see cref="ActiveRevisionGate"/>).
    /// </summary>
    internal async Task GetRouteConflictsAsync(HttpContext context)
    {
        var environment = RouteEnvironment(context);
        var ct = context.RequestAborted;
        byte[] body;
        await conflictGate.EnterAsync(ct);
        try
        {
            body = await ReadRouteConflictsAsync(environment, ct);
        }
        finally
        {
            // Yanıt yazımı yuvanın dışındadır: yavaş istemci yuvayı tutamaz.
            conflictGate.Release();
        }

        await ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, null, body);
    }

    // Raporun JSON baytları. Ayrı metottur: revizyon içeriği bu metodun yerelidir ve yanıt yazılırken bellekte tutulmaz.
    private async Task<byte[]> ReadRouteConflictsAsync(string environment, CancellationToken ct)
    {
        long active;
        RevisionRecord? record = null;
        await using (var transaction = await store.BeginAsync(StoreAccess.Read, ct))
        {
            await DeploymentService.EnsureEnvironmentAsync(transaction, environment, ct);
            active = await revisions.GetActiveAsync(transaction, environment, ct);
            if (active > 0)
            {
                record = await transaction.GetRevisionRecordAsync(environment, active, ct)
                    ?? throw new InvalidOperationException("The active revision record does not exist.");
            }
        }

        // Çözme ve hesap CPU işidir; okuma işlemi bu sırada açık tutulmaz.
        var conflicts = record is null ? null : ComputeRouteConflicts(environment, record);
        var report = new RouteConflictReport
        {
            Environment = environment,
            Revision = active,
            Total = conflicts?.Total ?? 0,
            Items = [.. (conflicts?.Items ?? []).Select(item => new RouteConflict
            {
                ProxyId = item.ProxyId,
                Path = item.Path,
                WinnerProxyId = item.WinnerProxyId,
                WinnerPath = item.WinnerPath,
            })],
        };
        return JsonSerializer.SerializeToUtf8Bytes(report, ManagementJsonContext.Default.RouteConflictReport);
    }

    /// <summary>Dağıtım işlemi. Sıra: ortam (404), gövde (415, 413, 400), alan kuralları (422), işlem.</summary>
    internal async Task DeployAsync(HttpContext context)
    {
        var environment = RouteEnvironment(context);
        var ct = context.RequestAborted;

        // Gövde kilit altında okunmasın diye ortam ayrı bir okumada denetlenir; işlemde yeniden denetlenir.
        await using (var check = await store.BeginAsync(StoreAccess.Read, ct))
        {
            await DeploymentService.EnsureEnvironmentAsync(check, environment, ct);
        }

        var request = await ManagementRequest.ReadDtoAsync(context, ManagementJsonContext.Default.DeploymentRequest);
        if (CheckRequest(request) is { Count: > 0 } errors)
        {
            throw new ManagementProblemException(ManagementErrors.ValidationFailed, errors);
        }

        var result = await deployments.ExecuteAsync(context, environment, request, ct);
        await ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, null,
            JsonSerializer.SerializeToUtf8Bytes(result, ManagementJsonContext.Default.DeploymentResult));
    }

    /// <summary>Revizyon geçmişi: en yeni önce, yalnız bu enkarnasyonun (<c>first_revision</c> ve sonrası) revizyonları.</summary>
    internal async Task ListRevisionsAsync(HttpContext context)
    {
        var environment = RouteEnvironment(context);
        var queryErrors = ParseRevisionQuery(context.Request.Query, out var before, out var limit);
        var ct = context.RequestAborted;
        IReadOnlyList<RevisionSummaryRecord> records = [];
        await using (var transaction = await store.BeginAsync(StoreAccess.Read, ct))
        {
            await DeploymentService.EnsureEnvironmentAsync(transaction, environment, ct);
            if (queryErrors.Count > 0)
            {
                throw new ManagementProblemException(ManagementErrors.ValidationFailed, queryErrors);
            }

            if (await revisions.GetFirstRevisionAsync(transaction, environment, ct) is { } first)
            {
                records = await transaction.ListRevisionSummariesAsync(environment, first, before, limit, ct);
            }
        }

        var items = records.Select(Summary).ToList();
        var body = JsonSerializer.SerializeToUtf8Bytes(new ResourceList<RevisionSummary> { Items = items },
            ManagementJsonContext.Default.ResourceListRevisionSummary);
        await ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, null, body);
    }

    /// <summary>
    /// Revizyon silme (FR-12.3). Sıra: ortam ve revizyon (404, <see cref="FindRevisionAsync"/>), etkin revizyon (409
    /// ERR-609 <c>revision_active</c>), keep işareti (409 ERR-609 <c>revision_kept</c>). Başarıda satır ve audit aynı
    /// işlemde yazılır; 204 döner. Etkin revizyon değişmediği için sinyal verilmez.
    /// </summary>
    internal async Task DeleteRevisionAsync(HttpContext context)
    {
        var environment = RouteEnvironment(context);
        var ct = context.RequestAborted;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            var (summary, active) = await FindRevisionAsync(transaction, context, environment, ct);
            if (summary.Revision == active)
            {
                throw InUse(ManagementErrorCodes.RevisionActive, RevisionActiveMessage);
            }

            if (summary.Keep)
            {
                throw InUse(ManagementErrorCodes.RevisionKept, RevisionKeptMessage);
            }

            // Satır aynı yazma işleminde okundu; tek yazıcı kuralıyla silinmemesi tutarsız bir depodur.
            if (!await transaction.DeleteRevisionAsync(environment, summary.Revision, ct))
            {
                throw new InvalidOperationException("The revision record could not be deleted.");
            }

            await AuditLog.AppendAsync(transaction, context, DeleteRevisionAction, Target(environment),
                new Dictionary<string, object?> { ["revision"] = summary.Revision }, ct);
            await transaction.CommitAsync(ct);
        }

        context.Response.StatusCode = StatusCodes.Status204NoContent;
    }

    /// <summary>
    /// Revizyonun keep işareti (FR-12.4). Sıra: ortam ve revizyon (404), gövde (415, 413, 400), yazma işleminde ortam ve
    /// revizyon yeniden (404). Değer aynı olsa da her başarı audit yazar; 200 <see cref="RevisionSummary"/> döner.
    /// </summary>
    internal async Task SetRevisionKeepAsync(HttpContext context)
    {
        var environment = RouteEnvironment(context);
        var ct = context.RequestAborted;

        // Gövde kilit altında okunmasın diye kaynak ayrı bir okumada denetlenir; işlemde yeniden denetlenir.
        await using (var check = await store.BeginAsync(StoreAccess.Read, ct))
        {
            await FindRevisionAsync(check, context, environment, ct);
        }

        var request = await ManagementRequest.ReadDtoAsync(context, ManagementJsonContext.Default.RevisionKeepRequest);
        RevisionSummaryRecord updated;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            var (summary, _) = await FindRevisionAsync(transaction, context, environment, ct);
            if (!await transaction.SetRevisionKeepAsync(environment, summary.Revision, request.Keep, ct))
            {
                throw new InvalidOperationException("The revision keep flag could not be written.");
            }

            await AuditLog.AppendAsync(transaction, context, KeepRevisionAction, Target(environment),
                new Dictionary<string, object?> { ["revision"] = summary.Revision, ["keep"] = request.Keep }, ct);
            await transaction.CommitAsync(ct);
            updated = summary with { Keep = request.Keep };
        }

        await ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, null,
            JsonSerializer.SerializeToUtf8Bytes(Summary(updated), ManagementJsonContext.Default.RevisionSummary));
    }

    /// <summary>İsteğin alan kuralları (422 ERR-602); sorun yoksa boş liste. Eylem geçersizse eyleme bağlı kurallar atlanır.</summary>
    internal static List<ProblemError> CheckRequest(DeploymentRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var errors = new List<ProblemError>();
        var action = request.Action;
        if (!DeploymentActions.All.Contains(action, StringComparer.Ordinal))
        {
            errors.Add(Error("$.action", ConfigErrorCodes.InvalidValue, ActionMessage));
        }
        else
        {
            var needsProxy = action is DeploymentActions.Deploy or DeploymentActions.Undeploy;
            if (needsProxy && request.ProxyId is null)
            {
                errors.Add(Error("$.proxy_id", ConfigErrorCodes.InvalidValue, ProxyIdRequiredMessage));
            }
            else if (needsProxy && !ConfigNames.IsIdentifier(request.ProxyId))
            {
                errors.Add(Error("$.proxy_id", ConfigErrorCodes.InvalidValue, ProxyIdFormatMessage));
            }
            else if (!needsProxy && request.ProxyId is not null)
            {
                errors.Add(Error("$.proxy_id", ConfigErrorCodes.InvalidValue, ProxyIdNotAllowedMessage));
            }

            if (request.ProxyVersion is not null && action != DeploymentActions.Deploy)
            {
                errors.Add(Error("$.proxy_version", ConfigErrorCodes.InvalidValue, ProxyVersionNotAllowedMessage));
            }

            if (request.TargetRevision is not null && action != DeploymentActions.Rollback)
            {
                errors.Add(Error("$.target_revision", ConfigErrorCodes.InvalidValue, TargetRevisionNotAllowedMessage));
            }
        }

        if (request.Description is { } description)
        {
            if (description.Length > MaxDescriptionLength)
            {
                errors.Add(Error("$.description", ConfigErrorCodes.OutOfRange, DescriptionLengthMessage));
            }
            else if (!IsPlainText(description))
            {
                errors.Add(Error("$.description", ConfigErrorCodes.InvalidValue, DescriptionTextMessage));
            }
        }

        if (request.ExpectedRevision is null && !request.DryRun)
        {
            errors.Add(Error("$.expected_revision", ConfigErrorCodes.InvalidValue, ExpectedRevisionRequiredMessage));
        }
        else if (request.ExpectedRevision < 0)
        {
            errors.Add(Error("$.expected_revision", ConfigErrorCodes.InvalidValue, ExpectedRevisionNegativeMessage));
        }

        return errors;
    }

    /// <summary>
    /// <c>before</c> ve <c>limit</c> sorgu parametreleri: sayı değilse <c>invalid_value</c>, aralık dışıysa
    /// <c>out_of_range</c> (yollar <c>query.before</c>, <c>query.limit</c>). <c>limit</c> verilmezse 20'dir.
    /// </summary>
    internal static List<ProblemError> ParseRevisionQuery(IQueryCollection query, out long? before, out int limit)
    {
        ArgumentNullException.ThrowIfNull(query);
        var errors = new List<ProblemError>();
        before = null;
        limit = DefaultLimit;
        if (query.TryGetValue(LimitKey, out var limitValues))
        {
            if (!TryParseInteger(limitValues, out var value))
            {
                errors.Add(Error("query.limit", ConfigErrorCodes.InvalidValue, LimitNumberMessage));
            }
            else if (value is < 1 or > MaxLimit)
            {
                errors.Add(Error("query.limit", ConfigErrorCodes.OutOfRange, LimitRangeMessage));
            }
            else
            {
                limit = (int)value;
            }
        }

        if (query.TryGetValue(BeforeKey, out var beforeValues))
        {
            if (!TryParseInteger(beforeValues, out var value))
            {
                errors.Add(Error("query.before", ConfigErrorCodes.InvalidValue, BeforeNumberMessage));
            }
            else if (value < 1)
            {
                errors.Add(Error("query.before", ConfigErrorCodes.OutOfRange, BeforeRangeMessage));
            }
            else
            {
                before = value;
            }
        }

        return errors;
    }

    // Tek değerli, isteğe bağlı eksi işaretli ondalık tam sayı. long aralığını aşan sayı da sayıdır; aralık dışı sayılsın
    // diye sınır değerine sıkıştırılır.
    private static bool TryParseInteger(StringValues values, out long value)
    {
        value = 0;
        if (values.Count != 1 || values[0] is not { Length: > 0 } text)
        {
            return false;
        }

        var negative = text[0] == '-';
        var digits = text.AsSpan(negative ? 1 : 0);
        if (digits.IsEmpty || digits.ContainsAnyExceptInRange('0', '9'))
        {
            return false;
        }

        value = long.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var parsed)
            ? parsed
            : negative ? long.MinValue : long.MaxValue;
        return true;
    }

    // Denetim karakteri ya da eşi olmayan vekil yok: vekil depoda U+FFFD'ye dönüşür ve değer sessizce değişirdi.
    private static bool IsPlainText(string text)
    {
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (char.IsControl(c))
            {
                return false;
            }

            if (char.IsHighSurrogate(c) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                i++;
            }
            else if (char.IsSurrogate(c))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Yol parametresindeki revizyon (<c>…/revisions/{revision}/snapshot</c> ile aynı 404 kuralı): ortam yoksa, revizyon
    /// ondalık tam sayı değilse, bu enkarnasyonun [<c>first_revision</c>, etkin] aralığında değilse ya da kaydı yoksa
    /// (silinmiş ya da budanmış) 404 ERR-603. Revizyonun özetini ve etkin revizyonu döndürür.
    /// </summary>
    private async Task<(RevisionSummaryRecord Summary, long Active)> FindRevisionAsync(IConfigTransaction tx,
        HttpContext context, string environment, CancellationToken ct)
    {
        await DeploymentService.EnsureEnvironmentAsync(tx, environment, ct);
        var first = await revisions.GetFirstRevisionAsync(tx, environment, ct);
        var active = first is { } firstRevision
            ? EnvironmentRevisions.Active(await tx.GetRevisionAsync(environment, ct), firstRevision)
            : 0;
        if (!long.TryParse(context.Request.RouteValues[RevisionKey] as string, NumberStyles.None,
                CultureInfo.InvariantCulture, out var revision)
            || first is null || active == 0 || revision < first || revision > active)
        {
            throw new ManagementProblemException(ManagementErrors.NotFound);
        }

        // Özet içeriği okumaz.
        var summary = (await tx.ListRevisionSummariesAsync(environment, revision,
                revision == long.MaxValue ? null : revision + 1, 1, ct)).SingleOrDefault()
            ?? throw new ManagementProblemException(ManagementErrors.NotFound);
        return (summary, active);
    }

    private static RevisionSummary Summary(RevisionSummaryRecord record) => new()
    {
        Revision = record.Revision,
        Action = record.Action,
        ProxyId = record.ProxyId,
        SourceRevision = record.SourceRevision,
        Description = record.Description,
        Keep = record.Keep,
        CreatedAt = record.CreatedAt,
        Actor = record.Actor,
    };

    // Revizyon dağıtımda doğrulanmıştır; doğrulama yinelenmez. Çözüm hataları taşınmaz, istisna metni sabittir.
    private RouteConflictResult ComputeRouteConflicts(string environment, RevisionRecord record)
    {
        var snapshot = codec.Decode(environment, record.Revision, record.Content);
        return VariableResolver.TryResolve(snapshot, out var resolved, out _)
            ? RouteConflicts.Compute(resolved, DeploymentService.MaxRouteConflicts)
            : throw new InvalidDataException("The variables of the active revision could not be resolved.");
    }

    // Yol parametresi ad kuralına göre denetlenmez; belge yoksa 404 döner. Boş değer hiçbir ortamın adı değildir.
    private static string RouteEnvironment(HttpContext context) =>
        context.Request.RouteValues[RouteKey] is string { Length: > 0 } name
            ? name
            : throw new ManagementProblemException(ManagementErrors.NotFound);

    private static string Target(string environment) => DocumentKinds.Environment + "/" + environment;

    private static ManagementProblemException InUse(string code, string message) =>
        new(ManagementErrors.InUse, [Error(RevisionPath, code, message)]);

    private static ProblemError Error(string path, string code, string message) =>
        new() { Path = path, Code = code, Message = message };

    private static DeploymentEndpoints Resolve(HttpContext context) =>
        context.RequestServices.GetRequiredService<DeploymentEndpoints>();
}
