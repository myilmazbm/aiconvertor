using System.Text.Json;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Common;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.Api.Contracts.Problems;
using AiConvertor.Api.Contracts.Variables;
using AiConvertor.ControlPlane.Audit;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Http;
using AiConvertor.Core.Configuration;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace AiConvertor.ControlPlane.Configuration;

/// <summary>
/// Global ve ortama özel değişken uçları (docs/yonetim-api.md "Değişkenler"; FR-17.2, MR-15). Global kapsamın ortamı
/// <c>""</c>'dir. Secret değişkenin değeri yanıtlara yazılmaz. PUT bir upsert'tür; yazmalar If-Match ile korunur ve
/// audit satırıyla aynı işlemde commit edilir. Audit'e değer yazılmaz.
/// </summary>
internal sealed class VariableEndpoints(IConfigStore store, VariableStore variables)
{
    internal const string SetAction = "variable.set";
    internal const string DeleteAction = "variable.delete";
    internal const string NameMessage =
        "Variable names must be 1-64 characters of A-Z, 0-9 or '_' and must not start with a digit.";
    internal const string ValueMessage = "Variable value must be at most 8192 characters.";
    internal const string CountMessage = "A scope must have at most 256 variables.";

    private const string EnvironmentKey = "environment";
    private const string NameKey = "name";

    public static void Map(RouteGroupBuilder v1)
    {
        ArgumentNullException.ThrowIfNull(v1);
        foreach (var (prefix, scoped) in new[] { ("/variables", false), ("/environments/{environment}/variables", true) })
        {
            v1.MapGet(prefix, context => Resolve(context).ListAsync(context, scoped));
            v1.MapGet(prefix + "/{name}", context => Resolve(context).GetAsync(context, scoped));
            v1.MapPut(prefix + "/{name}", context => Resolve(context).PutAsync(context, scoped));
            v1.MapDelete(prefix + "/{name}", context => Resolve(context).DeleteAsync(context, scoped));
        }
    }

    internal async Task ListAsync(HttpContext context, bool scoped)
    {
        var environment = ScopeEnvironment(context, scoped);
        var ct = context.RequestAborted;
        var items = new List<VariableResource>();
        await using (var transaction = await store.BeginAsync(StoreAccess.Read, ct))
        {
            await EnsureEnvironmentAsync(transaction, environment, ct);

            // Depo listesi id'ye, yani ada göre ordinal sıralıdır. Secret değerler çözülmez.
            foreach (var stored in await transaction.ListDocumentsAsync(DocumentKinds.Variable, environment, ct))
            {
                items.Add(ToResource(stored));
            }
        }

        var body = JsonSerializer.SerializeToUtf8Bytes(new ResourceList<VariableResource> { Items = items },
            ManagementJsonContext.Default.ResourceListVariableResource);
        await ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, null, body);
    }

    internal async Task GetAsync(HttpContext context, bool scoped)
    {
        var environment = ScopeEnvironment(context, scoped);
        var name = RouteValue(context, NameKey);
        var ct = context.RequestAborted;
        StoredDocument? stored;
        await using (var transaction = await store.BeginAsync(StoreAccess.Read, ct))
        {
            await EnsureEnvironmentAsync(transaction, environment, ct);
            stored = await transaction.GetDocumentAsync(DocumentKinds.Variable, environment, name, ct);
        }

        if (stored is null)
        {
            throw new ManagementProblemException(ManagementErrors.NotFound);
        }

        await WriteAsync(context, StatusCodes.Status200OK, stored.Version, ToResource(stored));
    }

    internal async Task PutAsync(HttpContext context, bool scoped)
    {
        var environment = ScopeEnvironment(context, scoped);
        var ct = context.RequestAborted;
        if (scoped)
        {
            // Sıra: ortam, ad, gövde. Gövde kilit altında okunmasın diye ortam ayrı bir okumada denetlenir; yazma
            // işleminde yeniden denetlenir.
            await using var check = await store.BeginAsync(StoreAccess.Read, ct);
            await EnsureEnvironmentAsync(check, environment, ct);
        }

        if (context.Request.RouteValues[NameKey] is not string name || !ConfigNames.IsVariableName(name))
        {
            throw Invalid("route.name", ConfigErrorCodes.InvalidVariable, NameMessage);
        }

        var write = await ManagementRequest.ReadDtoAsync(context, ManagementJsonContext.Default.VariableWrite);
        if (write.Value.Length > ConfigNames.MaxVariableValueLength)
        {
            throw Invalid("$.value", ConfigErrorCodes.OutOfRange, ValueMessage);
        }

        // Şifreleme kilitten önce yapılır.
        var document = variables.CreateWrite(environment, name, write.Value, write.Secret);
        long version;
        bool created;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            // Arada silinen ortama yazılan değişken, aynı adla yeniden oluşturulan ortamda görünürdü.
            await EnsureEnvironmentAsync(transaction, environment, ct);
            var stored = await transaction.GetDocumentAsync(DocumentKinds.Variable, environment, name, ct);
            ResourceResponses.EnsureMatch(EvaluateUpsert(context.Request, stored?.Version));
            created = stored is null;
            if (stored is null)
            {
                if ((await transaction.ListDocumentsAsync(DocumentKinds.Variable, environment, ct)).Count
                    >= ConfigNames.MaxVariableCount)
                {
                    throw Invalid("$", ConfigErrorCodes.OutOfRange, CountMessage);
                }

                version = await transaction.TryInsertDocumentAsync(document, ct)
                    ? 1
                    : throw new ManagementProblemException(ManagementErrors.PreconditionFailed);
            }
            else
            {
                version = await transaction.TryUpdateDocumentAsync(document, stored.Version, ct)
                    ?? throw new ManagementProblemException(ManagementErrors.PreconditionFailed);
            }

            await AuditLog.AppendAsync(transaction, context, SetAction, Target(environment, name),
                new Dictionary<string, object?> { ["secret"] = write.Secret, ["version"] = version }, ct);
            await transaction.CommitAsync(ct);
        }

        if (created)
        {
            context.Response.Headers.Location = "/v1" + (environment.Length == 0 ? "" : "/environments/" + environment)
                + "/variables/" + name;
        }

        await WriteAsync(context, created ? StatusCodes.Status201Created : StatusCodes.Status200OK, version,
            ToResource(environment, name, write.Secret, write.Value, version));
    }

    internal async Task DeleteAsync(HttpContext context, bool scoped)
    {
        var environment = ScopeEnvironment(context, scoped);
        var name = RouteValue(context, NameKey);
        var ct = context.RequestAborted;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            await EnsureEnvironmentAsync(transaction, environment, ct);
            var stored = await transaction.GetDocumentAsync(DocumentKinds.Variable, environment, name, ct)
                ?? throw new ManagementProblemException(ManagementErrors.NotFound);
            ResourceResponses.EnsureMatch(EntityTag.Evaluate(context.Request, stored.Version));
            var secret = variables.Read(stored).Secret;
            if (!await transaction.TryDeleteDocumentAsync(DocumentKinds.Variable, environment, name, stored.Version, ct))
            {
                throw new ManagementProblemException(ManagementErrors.PreconditionFailed);
            }

            await AuditLog.AppendAsync(transaction, context, DeleteAction, Target(environment, name),
                new Dictionary<string, object?> { ["secret"] = secret }, ct);
            await transaction.CommitAsync(ct);
        }

        context.Response.StatusCode = StatusCodes.Status204NoContent;
    }

    /// <summary>
    /// Upsert'ün If-Match kararı. Değişken varken genel kural geçerlidir (yoksa ya da <c>*</c> ise 428, farklıysa 412).
    /// Değişken yokken (<paramref name="currentVersion"/> null) başlık gönderilmemelidir: gönderilmişse <c>*</c> dahil
    /// <see cref="EntityTagMatch.Mismatch"/> (412), gönderilmemişse oluşturma için <see cref="EntityTagMatch.Match"/>.
    /// </summary>
    internal static EntityTagMatch EvaluateUpsert(HttpRequest request, long? currentVersion)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (currentVersion is { } version)
        {
            return EntityTag.Evaluate(request, version);
        }

        return request.Headers.IfMatch.Count > 0 ? EntityTagMatch.Mismatch : EntityTagMatch.Match;
    }

    private VariableResource ToResource(StoredDocument stored)
    {
        var document = variables.Read(stored);
        return ToResource(stored.Environment, stored.Id, document.Secret, document.Value, stored.Version);
    }

    private static VariableResource ToResource(string environment, string name, bool secret, string value, long version) =>
        new()
        {
            Name = name,
            Scope = environment.Length == 0 ? VariableScopes.Global : VariableScopes.Environment,
            Environment = environment.Length == 0 ? null : environment,
            Secret = secret,
            Value = secret ? null : value,
            Etag = EntityTag.Format(version),
        };

    private static Task WriteAsync(HttpContext context, int status, long version, VariableResource resource) =>
        ResourceResponses.WriteAsync(context, status, version,
            JsonSerializer.SerializeToUtf8Bytes(resource, ManagementJsonContext.Default.VariableResource));

    private static async Task EnsureEnvironmentAsync(IConfigTransaction transaction, string environment, CancellationToken ct)
    {
        if (environment.Length > 0
            && await transaction.GetDocumentAsync(DocumentKinds.Environment, "", environment, ct) is null)
        {
            throw new ManagementProblemException(ManagementErrors.NotFound);
        }
    }

    private static string ScopeEnvironment(HttpContext context, bool scoped) =>
        scoped ? RouteValue(context, EnvironmentKey) : "";

    // Yol parametresi GET ve DELETE'te ad kuralına göre denetlenmez; belge yoksa 404 döner. Boş değer hiçbir belgenin
    // adı değildir.
    private static string RouteValue(HttpContext context, string key) =>
        context.Request.RouteValues[key] is string { Length: > 0 } value
            ? value
            : throw new ManagementProblemException(ManagementErrors.NotFound);

    private static string Target(string environment, string name) =>
        DocumentKinds.Variable + "/" + (environment.Length == 0 ? VariableScopes.Global : environment) + "/" + name;

    private static ManagementProblemException Invalid(string path, string code, string message) =>
        new(ManagementErrors.ValidationFailed, [new ProblemError { Path = path, Code = code, Message = message }]);

    private static VariableEndpoints Resolve(HttpContext context) =>
        context.RequestServices.GetRequiredService<VariableEndpoints>();
}
