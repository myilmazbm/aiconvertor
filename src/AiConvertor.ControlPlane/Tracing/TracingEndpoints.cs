using System.Text.Json;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Environments;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.Api.Contracts.Problems;
using AiConvertor.ControlPlane.Audit;
using AiConvertor.ControlPlane.Configuration;
using AiConvertor.ControlPlane.Deployment;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Http;
using AiConvertor.ControlPlane.Sync;
using AiConvertor.Core.Configuration;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Tracing;

/// <summary>
/// İzleme oturumu uçları (docs/yonetim-api.md "İzleme"; FR-11.5 çekirdeği, K-036 (e)): durum (<c>viewer</c>), başlatma ve
/// durdurma (<c>operator</c>). Oturum ortam başına tektir ve <see cref="TracingSessions"/>'tadır. Değişiklik audit
/// satırıyla aynı yazma işlemindedir; commit'ten sonra <see cref="RevisionFeed"/> sinyali bekleyen olay akışlarını ve
/// yoklamaları uyandırır. ETag yoktur.
/// </summary>
internal sealed class TracingEndpoints(IConfigStore store, RevisionFeed feed, TimeProvider time,
    ILogger<TracingEndpoints> logger)
{
    internal const string StartAction = "tracing.start";
    internal const string StopAction = "tracing.stop";
    internal const string UnknownProxyMessage = "The proxy draft does not exist.";

    private const string RouteKey = "environment";
    private const string ProxyIdPath = "$.proxy_id";
    private const string Path = "/environments/{environment}/tracing";

    public static void Map(RouteGroupBuilder v1)
    {
        ArgumentNullException.ThrowIfNull(v1);
        v1.MapGet(Path, context => Resolve(context).GetAsync(context));
        v1.MapPut(Path, context => Resolve(context).StartAsync(context));
        v1.MapDelete(Path, context => Resolve(context).StopAsync(context));
    }

    /// <summary>Ortamın oturum durumu; <c>active</c> kontrol düzleminin saatiyle <c>until &gt; now</c>'dır.</summary>
    internal async Task GetAsync(HttpContext context)
    {
        var environment = RouteEnvironment(context);
        var ct = context.RequestAborted;
        TracingDocument? session;
        await using (var read = await store.BeginAsync(StoreAccess.Read, ct))
        {
            await DeploymentService.EnsureEnvironmentAsync(read, environment, ct);
            session = await TracingSessions.ReadAsync(read, environment, logger, ct);
        }

        await WriteStatusAsync(context, environment, session);
    }

    /// <summary>
    /// Oturumu başlatır ya da var olanın yerine yenisini koyar. Sıra: ortam (404), gövde (415, 413, 400), alan kuralı
    /// (422 <c>invalid_value</c>), yazma işleminde ortam (404) ve proxy taslağı (422 <c>unknown_proxy</c>).
    /// </summary>
    internal async Task StartAsync(HttpContext context)
    {
        var environment = RouteEnvironment(context);
        var ct = context.RequestAborted;

        // Gövde kilit altında okunmasın diye ortam ayrı bir okumada denetlenir; işlemde yeniden denetlenir.
        await using (var check = await store.BeginAsync(StoreAccess.Read, ct))
        {
            await DeploymentService.EnsureEnvironmentAsync(check, environment, ct);
        }

        var request = await ManagementRequest.ReadDtoAsync(context, ManagementJsonContext.Default.TracingRequest);
        var proxyId = request.ProxyId;
        if (proxyId is not null && !ConfigNames.IsIdentifier(proxyId))
        {
            throw Invalid(ConfigErrorCodes.InvalidValue, DeploymentEndpoints.ProxyIdFormatMessage);
        }

        TracingDocument session;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            await DeploymentService.EnsureEnvironmentAsync(transaction, environment, ct);
            if (proxyId is not null && await transaction.GetDocumentAsync(DocumentKinds.Proxy, "", proxyId, ct) is null)
            {
                throw Invalid(ManagementErrorCodes.UnknownProxy, UnknownProxyMessage);
            }

            session = await TracingSessions.StartAsync(transaction, environment, proxyId, Actor(context),
                time.GetUtcNow(), logger, ct);
            await AuditLog.AppendAsync(transaction, context, StartAction, Target(environment), Details(session), ct);
            await transaction.CommitAsync(ct);
        }

        feed.Signal(environment);
        await WriteStatusAsync(context, environment, session);
    }

    /// <summary>
    /// Etkin oturumu kapatır; 204. Etkin oturum yoksa da 204'tür: belge, belirteç ve audit değişmez ve sinyal verilmez.
    /// </summary>
    internal async Task StopAsync(HttpContext context)
    {
        var environment = RouteEnvironment(context);
        var ct = context.RequestAborted;
        TracingDocument? stopped;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            await DeploymentService.EnsureEnvironmentAsync(transaction, environment, ct);
            stopped = await TracingSessions.StopAsync(transaction, environment, time.GetUtcNow(), logger, ct);
            if (stopped is not null)
            {
                await AuditLog.AppendAsync(transaction, context, StopAction, Target(environment), Details(stopped), ct);
                await transaction.CommitAsync(ct);
            }
        }

        if (stopped is not null)
        {
            feed.Signal(environment);
        }

        context.Response.StatusCode = StatusCodes.Status204NoContent;
    }

    /// <summary>Durum gövdesi: kapanan oturumda yalnız ortam ve <c>active</c> false; süresi dolanda son oturumun alanları.</summary>
    internal static TracingStatus Status(string environment, TracingDocument? session, DateTimeOffset now) => new()
    {
        Environment = environment,
        Active = session?.IsActiveAt(now) == true,
        ProxyId = session?.ProxyId,
        StartedAt = session?.StartedAt,
        Until = session?.Until,
        StartedBy = session?.StartedBy,
    };

    private Task WriteStatusAsync(HttpContext context, string environment, TracingDocument? session) =>
        ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, null, JsonSerializer.SerializeToUtf8Bytes(
            Status(environment, session, time.GetUtcNow()), ManagementJsonContext.Default.TracingStatus));

    private static ManagementProblemException Invalid(string code, string message) =>
        new(ManagementErrors.ValidationFailed, [new ProblemError { Path = ProxyIdPath, Code = code, Message = message }]);

    // Aktör audit satırınınkiyle aynı kuraldandır.
    private static string Actor(HttpContext context) =>
        context.User.FindFirst(AuditLog.ActorClaimType)?.Value ?? AuditLog.AnonymousActor;

    private static string Target(string environment) => DocumentKinds.Tracing + "/" + environment;

    // Süzgeçsiz oturumun satırı proxy_id taşımaz (dağıtım audit'inin emsali).
    private static Dictionary<string, object?>? Details(TracingDocument session) =>
        session.ProxyId is { } proxyId ? new() { ["proxy_id"] = proxyId } : null;

    // Yol parametresi ad kuralına göre denetlenmez; ortam yoksa 404 döner. Boş değer hiçbir ortamın adı değildir.
    private static string RouteEnvironment(HttpContext context) =>
        context.Request.RouteValues[RouteKey] is string { Length: > 0 } name
            ? name
            : throw new ManagementProblemException(ManagementErrors.NotFound);

    private static TracingEndpoints Resolve(HttpContext context) =>
        context.RequestServices.GetRequiredService<TracingEndpoints>();
}
