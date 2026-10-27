using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Common;
using AiConvertor.Api.Contracts.Consumers;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.Api.Contracts.Problems;
using AiConvertor.ControlPlane.Access;
using AiConvertor.ControlPlane.Audit;
using AiConvertor.ControlPlane.Configuration;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Http;
using AiConvertor.ControlPlane.Sync;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Sync;
using AiConvertor.Identity.Credentials;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Consumers;

/// <summary>
/// Tüketici ve kimlik bilgisi uçları (docs/yonetim-api.md "Tüketiciler ve kimlik bilgileri"; spec §6.2, FR-10.3–10.5,
/// K-028 (b), (c), (g)). Tüketici kurulum geneldir; kimlik bilgisi tüketiciye ve bir ortama bağlıdır. Secret yalnız
/// oluşturma yanıtında bir kez görünür; depoda ve audit'te yalnız özeti vardır. Kimlik bilgisini değiştiren her işlem
/// etkilenen her ortamın neslini aynı yazma işleminde 1 artırır ve commit'ten sonra o ortamların sinyalini verir
/// (<see cref="RevisionFeed"/>). Kaynaklar güncellenemez; ETag ve <c>If-Match</c> yoktur.
/// </summary>
internal sealed class ConsumerEndpoints(
    IConfigStore store,
    SigningKeys keys,
    RevisionFeed feed,
    TimeProvider time,
    ILogger<ConsumerEndpoints> logger)
{
    internal const string CreateAction = "consumer.create";
    internal const string DeleteAction = "consumer.delete";
    internal const string CredentialCreateAction = "credential.create";
    internal const string CredentialDeleteAction = "credential.delete";

    internal const string IdMessage = "id must be 1-64 characters of a-z, 0-9 or '-'.";
    internal const string TypeMessage = "type must be api_key, basic or client.";
    internal const string TtlTypeMessage = "token_ttl_seconds is allowed only for client credentials.";
    internal const string TtlRangeMessage = "token_ttl_seconds must be between 60 and 86400.";
    internal const string ConsumerLimitMessage = "The installation must have at most 5000 consumers.";
    internal const string CredentialLimitMessage =
        "A consumer must have at most 5 credentials of a type in an environment.";

    private const string IdKey = "id";
    private const string EnvironmentKey = "environment";
    private const string CredentialIdKey = "credentialId";
    private const string TtlPath = "$.token_ttl_seconds";

    public static void Map(RouteGroupBuilder v1)
    {
        ArgumentNullException.ThrowIfNull(v1);
        v1.MapGet("/consumers", context => Resolve(context).ListAsync(context));
        v1.MapPost("/consumers", context => Resolve(context).CreateAsync(context));
        v1.MapGet("/consumers/{id}", context => Resolve(context).GetAsync(context));
        v1.MapDelete("/consumers/{id}", context => Resolve(context).DeleteAsync(context));
        v1.MapPost("/environments/{environment}/consumers/{id}/credentials",
            context => Resolve(context).CreateCredentialAsync(context));
        v1.MapDelete("/environments/{environment}/consumers/{id}/credentials/{credentialId}",
            context => Resolve(context).DeleteCredentialAsync(context));
    }

    internal async Task ListAsync(HttpContext context)
    {
        var ct = context.RequestAborted;
        var items = new List<ConsumerSummary>();
        await using (var read = await store.BeginAsync(StoreAccess.Read, ct))
        {
            // Depo listesi id'ye göre ordinal sıralıdır.
            foreach (var stored in await read.ListDocumentsAsync(DocumentKinds.Consumer, "", ct))
            {
                items.Add(new ConsumerSummary { Id = stored.Id, CreatedAt = ConsumerDocument.Read(stored, logger).CreatedAt });
            }
        }

        await WriteAsync(context, StatusCodes.Status200OK, new ResourceList<ConsumerSummary> { Items = items },
            ManagementJsonContext.Default.ResourceListConsumerSummary);
    }

    /// <summary>
    /// Tüketici oluşturur. Sıra: gövde (415, 413, 400), id kuralı (422), aynı id (409), kurulum sınırı (422 <c>$</c>).
    /// Tüketici sayısı aynı işlemde 1 artar; hiçbir ortamın kimlik kümesi değişmediği için nesil değişmez.
    /// </summary>
    internal async Task CreateAsync(HttpContext context)
    {
        var request = await ManagementRequest.ReadDtoAsync(context, ManagementJsonContext.Default.ConsumerCreateRequest);
        if (!ConfigNames.IsIdentifier(request.Id))
        {
            throw Invalid("$.id", ConfigErrorCodes.InvalidValue, IdMessage);
        }

        var id = request.Id;
        var document = new ConsumerDocument { CreatedAt = time.GetUtcNow(), CreatedBy = Actor(context) };
        var ct = context.RequestAborted;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            if (!await transaction.TryInsertDocumentAsync(new DocumentWrite(
                    DocumentKinds.Consumer, "", id, DocumentKinds.CurrentVersion, document.ToJson()), ct))
            {
                throw new ManagementProblemException(ManagementErrors.AlreadyExists);
            }

            // Sınır aşımında istisna işlemi geri alır; eklenen belge de kalmaz.
            var (meta, count) = await ReadCountAsync(transaction, ct);
            if (count >= IdentitySetRules.MaxConsumers)
            {
                throw Invalid("$", ConfigErrorCodes.OutOfRange, ConsumerLimitMessage);
            }

            await WriteCountAsync(transaction, meta, count + 1, ct);
            await AuditLog.AppendAsync(transaction, context, CreateAction, ConsumerTarget(id), null, ct);
            await transaction.CommitAsync(ct);
        }

        context.Response.Headers.Location = "/v1/consumers/" + id;
        await WriteAsync(context, StatusCodes.Status201Created,
            new ConsumerResource { Id = id, CreatedAt = document.CreatedAt, Credentials = [] },
            ManagementJsonContext.Default.ConsumerResource);
    }

    /// <summary>Tüketici ve bütün ortamlardaki kimlik bilgileri; önce ortama, sonra id'ye göre ordinal sıralı.</summary>
    internal async Task GetAsync(HttpContext context)
    {
        var id = RouteValue(context, IdKey);
        var ct = context.RequestAborted;
        ConsumerResource resource;
        await using (var read = await store.BeginAsync(StoreAccess.Read, ct))
        {
            var stored = await read.GetDocumentAsync(DocumentKinds.Consumer, "", id, ct)
                ?? throw new ManagementProblemException(ManagementErrors.NotFound);
            var credentials = (await ReadSetsAsync(read, id, ct))
                .SelectMany(s => s.Document.Credentials.Select(c => Summary(s.Environment, c)))
                .OrderBy(c => c.Environment, StringComparer.Ordinal).ThenBy(c => c.Id, StringComparer.Ordinal);
            resource = new ConsumerResource
            {
                Id = id,
                CreatedAt = ConsumerDocument.Read(stored, logger).CreatedAt,
                Credentials = [.. credentials],
            };
        }

        await WriteAsync(context, StatusCodes.Status200OK, resource, ManagementJsonContext.Default.ConsumerResource);
    }

    /// <summary>
    /// Tüketiciyi siler: aynı işlemde kimlik bilgisi olan her ortamın kümesi silinir ve o ortamın nesli 1 artar, tüketici
    /// sayısı 1 azalır. Commit'ten sonra etkilenen her ortamın sinyali verilir.
    /// </summary>
    internal async Task DeleteAsync(HttpContext context)
    {
        var id = RouteValue(context, IdKey);
        var ct = context.RequestAborted;
        var affected = new List<string>();
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            var stored = await transaction.GetDocumentAsync(DocumentKinds.Consumer, "", id, ct)
                ?? throw new ManagementProblemException(ManagementErrors.NotFound);
            var removed = 0;
            foreach (var set in await ReadSetsAsync(transaction, id, ct))
            {
                await WriteSetAsync(transaction, set.Environment, id, set.Stored, [], ct);
                await IdentityGenerations.BumpAsync(transaction, set.Environment, ct);
                removed += set.Document.Credentials.Count;
                affected.Add(set.Environment);
            }

            var (meta, count) = await ReadCountAsync(transaction, ct);
            if (meta is null || count < 1
                || !await transaction.TryDeleteDocumentAsync(DocumentKinds.Consumer, "", id, stored.Version, ct))
            {
                // Okunan belgeler tek yazıcı kuralıyla commit'e dek değişmez; başarısızlık tutarsız depodur.
                throw new InvalidOperationException("The consumer count is not consistent with the consumers.");
            }

            await WriteCountAsync(transaction, meta, count - 1, ct);
            await AuditLog.AppendAsync(transaction, context, DeleteAction, ConsumerTarget(id),
                new Dictionary<string, object?> { ["credentials"] = removed }, ct);
            await transaction.CommitAsync(ct);
        }

        foreach (var environment in affected)
        {
            feed.Signal(environment);
        }

        context.Response.StatusCode = StatusCodes.Status204NoContent;
    }

    /// <summary>
    /// Kimlik bilgisi oluşturur. Sıra: gövde (415, 413, 400), alan kuralları (422), yazma işleminde ortam ve tüketici
    /// (404), (tüketici, ortam, tür) sınırı (422 <c>$</c>). <c>client</c>'ta ortamın etkin imza anahtarı yoksa aynı işlemde
    /// üretilir. Nesil 1 artar; commit'ten sonra ortamın sinyali verilir. Yanıt secret'ı bir kez taşır ve
    /// <c>Location</c> taşımaz: kimlik bilgisinin okunabilir bir kaynağı yoktur (reveal yok).
    /// </summary>
    internal async Task CreateCredentialAsync(HttpContext context)
    {
        var environment = RouteValue(context, EnvironmentKey);
        var id = RouteValue(context, IdKey);
        var request = await ManagementRequest.ReadDtoAsync(context, ManagementJsonContext.Default.CredentialCreateRequest);
        if (Check(request) is { Count: > 0 } errors)
        {
            throw new ManagementProblemException(ManagementErrors.ValidationFailed, errors);
        }

        // Secret ve özet kilitten önce üretilir; depoya yalnız özet yazılır.
        var type = request.Type;
        var client = type is IdentitySetRules.ClientCredential;
        var credentialId = CredentialSecrets.NewCredentialId();
        var secret = type is IdentitySetRules.ApiKeyCredential
            ? CredentialSecrets.FormatApiKey(credentialId, CredentialSecrets.NewSecret())
            : CredentialSecrets.NewSecret();
        var entry = new CredentialEntry
        {
            Id = credentialId,
            Type = type,
            Hash = CredentialSecrets.Hash(secret),
            CreatedAt = time.GetUtcNow(),
            CreatedBy = Actor(context),
            TokenTtlSeconds = client ? request.TokenTtlSeconds ?? IdentitySetRules.DefaultTokenTtlSeconds : null,
        };
        var ct = context.RequestAborted;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            if (await transaction.GetDocumentAsync(DocumentKinds.Environment, "", environment, ct) is null
                || await transaction.GetDocumentAsync(DocumentKinds.Consumer, "", id, ct) is null)
            {
                throw new ManagementProblemException(ManagementErrors.NotFound);
            }

            var stored = await transaction.GetDocumentAsync(DocumentKinds.CredentialSet, environment, id, ct);
            IReadOnlyList<CredentialEntry> existing = stored is null ? [] : CredentialSetDocument.Read(stored, logger).Credentials;
            if (existing.Count(c => string.Equals(c.Type, type, StringComparison.Ordinal))
                >= IdentitySetRules.MaxCredentialsPerType)
            {
                throw Invalid("$", ConfigErrorCodes.OutOfRange, CredentialLimitMessage);
            }

            if (client)
            {
                await keys.EnsureActiveAsync(transaction, environment, context, ct);
            }

            await WriteSetAsync(transaction, environment, id, stored, [.. existing, entry], ct);
            await IdentityGenerations.BumpAsync(transaction, environment, ct);
            await AuditLog.AppendAsync(transaction, context, CredentialCreateAction, CredentialTarget(environment, credentialId),
                new Dictionary<string, object?> { ["consumer"] = id, ["type"] = type }, ct);
            await transaction.CommitAsync(ct);
        }

        feed.Signal(environment);
        await WriteAsync(context, StatusCodes.Status201Created, new CredentialCreatedResponse
        {
            Id = credentialId,
            Consumer = id,
            Environment = environment,
            Type = type,
            CreatedAt = entry.CreatedAt,
            Secret = secret,
            Username = type is IdentitySetRules.BasicCredential ? id : null,
            ClientId = client ? CredentialSecrets.ClientId(credentialId) : null,
            TokenTtlSeconds = entry.TokenTtlSeconds,
        }, ManagementJsonContext.Default.CredentialCreatedResponse);
    }

    /// <summary>
    /// Kimlik bilgisini siler; ortamın kümesinde yoksa 404. Son kimlik bilgisiyle küme belgesi silinir. Nesil 1 artar;
    /// commit'ten sonra ortamın sinyali verilir.
    /// </summary>
    internal async Task DeleteCredentialAsync(HttpContext context)
    {
        var environment = RouteValue(context, EnvironmentKey);
        var id = RouteValue(context, IdKey);
        var credentialId = RouteValue(context, CredentialIdKey);
        var ct = context.RequestAborted;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            // Ortam ve tüketici silinirken kümeleri de silinir: küme yoksa kimlik bilgisi de yoktur.
            var stored = await transaction.GetDocumentAsync(DocumentKinds.CredentialSet, environment, id, ct)
                ?? throw new ManagementProblemException(ManagementErrors.NotFound);
            var credentials = CredentialSetDocument.Read(stored, logger).Credentials;
            var remaining = credentials.Where(c => !string.Equals(c.Id, credentialId, StringComparison.Ordinal)).ToList();
            if (remaining.Count == credentials.Count)
            {
                throw new ManagementProblemException(ManagementErrors.NotFound);
            }

            await WriteSetAsync(transaction, environment, id, stored, remaining, ct);
            await IdentityGenerations.BumpAsync(transaction, environment, ct);
            await AuditLog.AppendAsync(transaction, context, CredentialDeleteAction, CredentialTarget(environment, credentialId),
                new Dictionary<string, object?> { ["consumer"] = id }, ct);
            await transaction.CommitAsync(ct);
        }

        feed.Signal(environment);
        context.Response.StatusCode = StatusCodes.Status204NoContent;
    }

    /// <summary>
    /// Oluşturma isteğinin alan hataları, bu sırayla: bilinmeyen tür (<c>$.type</c>), <c>client</c> dışında ömür ya da
    /// aralık dışı ömür (<c>$.token_ttl_seconds</c>). Hata yoksa boş liste.
    /// </summary>
    internal static List<ProblemError> Check(CredentialCreateRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var errors = new List<ProblemError>();
        if (!IdentitySetRules.CredentialTypes.Contains(request.Type, StringComparer.Ordinal))
        {
            errors.Add(Error("$.type", ConfigErrorCodes.InvalidValue, TypeMessage));
        }

        if (request.TokenTtlSeconds is { } ttl)
        {
            if (request.Type is not IdentitySetRules.ClientCredential)
            {
                errors.Add(Error(TtlPath, ConfigErrorCodes.InvalidValue, TtlTypeMessage));
            }
            else if (ttl is < IdentitySetRules.MinTokenTtlSeconds or > IdentitySetRules.MaxTokenTtlSeconds)
            {
                errors.Add(Error(TtlPath, ConfigErrorCodes.OutOfRange, TtlRangeMessage));
            }
        }

        return errors;
    }

    // Tüketicinin kimlik bilgisi kümeleri, ortam adına göre ordinal. Ortam silme ortamın kümelerini de sildiği için
    // yalnız var olan ortamlar aranır.
    private async Task<List<(string Environment, StoredDocument Stored, CredentialSetDocument Document)>> ReadSetsAsync(
        IConfigTransaction transaction, string consumer, CancellationToken ct)
    {
        var sets = new List<(string Environment, StoredDocument Stored, CredentialSetDocument Document)>();
        foreach (var environment in await transaction.ListDocumentsAsync(DocumentKinds.Environment, "", ct))
        {
            if (await transaction.GetDocumentAsync(DocumentKinds.CredentialSet, environment.Id, consumer, ct) is { } stored)
            {
                sets.Add((environment.Id, stored, CredentialSetDocument.Read(stored, logger)));
            }
        }

        return sets;
    }

    private async Task<(StoredDocument? Stored, int Count)> ReadCountAsync(IConfigTransaction transaction,
        CancellationToken ct)
    {
        var stored = await transaction.GetDocumentAsync(DocumentKinds.ConsumerMeta, "", DocumentKinds.ConsumerMetaId, ct);
        return (stored, stored is null ? 0 : ConsumerMetaDocument.Read(stored, logger).Count);
    }

    private static async Task WriteCountAsync(IConfigTransaction transaction, StoredDocument? stored, int count,
        CancellationToken ct)
    {
        var write = new DocumentWrite(DocumentKinds.ConsumerMeta, "", DocumentKinds.ConsumerMetaId,
            DocumentKinds.CurrentVersion, new ConsumerMetaDocument { Count = count }.ToJson());
        var written = stored is null
            ? await transaction.TryInsertDocumentAsync(write, ct)
            : await transaction.TryUpdateDocumentAsync(write, stored.Version, ct) is not null;
        if (!written)
        {
            throw new InvalidOperationException("The consumer count could not be written.");
        }
    }

    // Boş küme yazılmaz, belge silinir. Okunan belge tek yazıcı kuralıyla commit'e dek değişmez; başarısızlık tutarsız
    // depodur (500).
    private static async Task WriteSetAsync(IConfigTransaction transaction, string environment, string consumer,
        StoredDocument? stored, IReadOnlyList<CredentialEntry> credentials, CancellationToken ct)
    {
        bool written;
        if (credentials.Count == 0)
        {
            written = stored is not null && await transaction.TryDeleteDocumentAsync(
                DocumentKinds.CredentialSet, environment, consumer, stored.Version, ct);
        }
        else
        {
            var write = new DocumentWrite(DocumentKinds.CredentialSet, environment, consumer, DocumentKinds.CurrentVersion,
                new CredentialSetDocument { Credentials = credentials }.ToJson());
            written = stored is null
                ? await transaction.TryInsertDocumentAsync(write, ct)
                : await transaction.TryUpdateDocumentAsync(write, stored.Version, ct) is not null;
        }

        if (!written)
        {
            throw new InvalidOperationException("The credential set could not be written.");
        }
    }

    private static CredentialSummary Summary(string environment, CredentialEntry credential) => new()
    {
        Id = credential.Id,
        Environment = environment,
        Type = credential.Type,
        CreatedAt = credential.CreatedAt,
        ClientId = credential.Type is IdentitySetRules.ClientCredential ? CredentialSecrets.ClientId(credential.Id) : null,
        TokenTtlSeconds = credential.TokenTtlSeconds,
    };

    private static Task WriteAsync<T>(HttpContext context, int status, T value, JsonTypeInfo<T> typeInfo) =>
        ResourceResponses.WriteAsync(context, status, null, JsonSerializer.SerializeToUtf8Bytes(value, typeInfo));

    private static string Actor(HttpContext context) => context.User.FindFirst(AccessClaims.Actor)?.Value
        ?? throw new InvalidOperationException("The caller has no actor claim.");

    // Yol parametresi ad kuralına göre denetlenmez; kaynak yoksa 404 döner. Boş değer hiçbir kaynağın adı değildir.
    private static string RouteValue(HttpContext context, string key) =>
        context.Request.RouteValues[key] is string { Length: > 0 } value
            ? value
            : throw new ManagementProblemException(ManagementErrors.NotFound);

    private static string ConsumerTarget(string id) => DocumentKinds.Consumer + "/" + id;

    private static string CredentialTarget(string environment, string credentialId) =>
        "credential/" + environment + "/" + credentialId;

    private static ProblemError Error(string path, string code, string message) =>
        new() { Path = path, Code = code, Message = message };

    private static ManagementProblemException Invalid(string path, string code, string message) =>
        new(ManagementErrors.ValidationFailed, [Error(path, code, message)]);

    private static ConsumerEndpoints Resolve(HttpContext context) =>
        context.RequestServices.GetRequiredService<ConsumerEndpoints>();
}
