using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.Api.Contracts.Problems;
using AiConvertor.Api.Contracts.Proxies;
using AiConvertor.ControlPlane.Audit;
using AiConvertor.ControlPlane.Configuration;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Http;
using AiConvertor.Identity.Credentials;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Proxies;

/// <summary>
/// Proxy key uçları (docs/yonetim-api.md "Proxy key"; FR-1.4, K-034). Anahtar (proxy, ortam) başınadır ve taslaktan ayrı
/// bir <see cref="ProxyKeyDocument"/>'tadır. Secret yalnız üretim ve yenileme yanıtında bir kez görünür; depoda ve
/// audit'te yalnız özeti ya da <c>client_id</c>'si vardır. Anahtar işlemi revizyon üretmez ve sinyal vermez: yeni anahtar
/// revizyona yalnız deploy, redeploy ve rollback ile girer (<c>DeploymentService</c>). ETag ve <c>If-Match</c> yoktur;
/// yenilemenin güvencesi gövdedeki açık onaydır.
/// </summary>
internal sealed class ProxyKeyEndpoints(IConfigStore store, TimeProvider time, ILogger<ProxyKeyEndpoints> logger)
{
    internal const string CreateAction = "proxy_key.create";
    internal const string RotateAction = "proxy_key.rotate";
    internal const string ConfirmationMessage = "confirm must be true to rotate the proxy key.";

    private const string EnvironmentKey = "environment";
    private const string IdKey = "id";
    private const string ConfirmPath = "$.confirm";
    private const string KeyPath = "/environments/{environment}/proxies/{id}/proxy-key";

    public static void Map(RouteGroupBuilder v1)
    {
        ArgumentNullException.ThrowIfNull(v1);
        v1.MapGet(KeyPath, context => Resolve(context).GetAsync(context));
        v1.MapPost(KeyPath, context => Resolve(context).CreateAsync(context));
        v1.MapPost(KeyPath + "/rotate", context => Resolve(context).RotateAsync(context));
    }

    /// <summary>
    /// Anahtarın <c>client_id</c>'si ve zamanları. Anahtar yoksa 404 ERR-603: ortam ya da proxy silinirken anahtar
    /// belgeleri de silindiği için bu tek denetim ikisinin yokluğunu da kapsar.
    /// </summary>
    internal async Task GetAsync(HttpContext context)
    {
        var (environment, id) = Route(context);
        var ct = context.RequestAborted;
        ProxyKeyDocument key;
        await using (var read = await store.BeginAsync(StoreAccess.Read, ct))
        {
            var stored = await read.GetDocumentAsync(DocumentKinds.ProxyKey, environment, id, ct)
                ?? throw new ManagementProblemException(ManagementErrors.NotFound);
            key = ProxyKeyDocument.Read(stored, logger);
        }

        await WriteAsync(context, StatusCodes.Status200OK,
            new ProxyKeyResource { ClientId = key.ClientId, CreatedAt = key.CreatedAt, RotatedAt = key.RotatedAt },
            ManagementJsonContext.Default.ProxyKeyResource);
    }

    /// <summary>
    /// Anahtar üretir. Gövde okunmaz. Sıra yazma işleminde: ortam ya da proxy taslağı yoksa 404 ERR-603, anahtar varsa
    /// 409 ERR-604. Yanıt 201'dir ve <c>Location</c> taşımaz: oluşturulan kaynak isteğin hedef URI'sidir.
    /// </summary>
    internal async Task CreateAsync(HttpContext context)
    {
        var (environment, id) = Route(context);
        var ct = context.RequestAborted;

        // Secret ve özet kilitten önce üretilir; depoya yalnız özet yazılır.
        var (key, secret) = NewKey(time.GetUtcNow(), null);
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            if (await transaction.GetDocumentAsync(DocumentKinds.Environment, "", environment, ct) is null
                || await transaction.GetDocumentAsync(DocumentKinds.Proxy, "", id, ct) is null)
            {
                throw new ManagementProblemException(ManagementErrors.NotFound);
            }

            if (!await transaction.TryInsertDocumentAsync(Write(environment, id, key), ct))
            {
                throw new ManagementProblemException(ManagementErrors.AlreadyExists);
            }

            await AuditLog.AppendAsync(transaction, context, CreateAction, Target(environment, id), Details(key), ct);
            await transaction.CommitAsync(ct);
        }

        await WriteAsync(context, StatusCodes.Status201Created,
            new ProxyKeyCreated { ClientId = key.ClientId, ClientSecret = secret, CreatedAt = key.CreatedAt },
            ManagementJsonContext.Default.ProxyKeyCreated);
    }

    /// <summary>
    /// Anahtarı yeniler: yeni <c>client_id</c> ve secret üretilir, eski özet belgeden kalkar, <c>created_at</c> korunur.
    /// Sıra: gövde (415, 413, 400), onay (422 <c>confirmation_required</c> <c>$.confirm</c>), yazma işleminde anahtar
    /// (404). Gövde kilitten önce okunur ve denetlenir; reddedilen istek anahtarı değiştirmez.
    /// </summary>
    internal async Task RotateAsync(HttpContext context)
    {
        var (environment, id) = Route(context);
        var request = await ManagementRequest.ReadDtoAsync(context, ManagementJsonContext.Default.ProxyKeyRotateRequest);
        if (request.Confirm is not true)
        {
            throw new ManagementProblemException(ManagementErrors.ValidationFailed,
            [
                new ProblemError
                {
                    Path = ConfirmPath, Code = ManagementErrorCodes.ConfirmationRequired, Message = ConfirmationMessage,
                },
            ]);
        }

        var ct = context.RequestAborted;
        ProxyKeyDocument key;
        string secret;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            var stored = await transaction.GetDocumentAsync(DocumentKinds.ProxyKey, environment, id, ct)
                ?? throw new ManagementProblemException(ManagementErrors.NotFound);
            var current = ProxyKeyDocument.Read(stored, logger);
            (key, secret) = NewKey(current.CreatedAt, time.GetUtcNow());

            // Okunan belge tek yazıcı kuralıyla commit'e dek değişmez; başarısızlık tutarsız depodur (500).
            if (await transaction.TryUpdateDocumentAsync(Write(environment, id, key), stored.Version, ct) is null)
            {
                throw new InvalidOperationException("The proxy key document could not be written.");
            }

            await AuditLog.AppendAsync(transaction, context, RotateAction, Target(environment, id), Details(key), ct);
            await transaction.CommitAsync(ct);
        }

        await WriteAsync(context, StatusCodes.Status200OK, new ProxyKeyCreated
        {
            ClientId = key.ClientId,
            ClientSecret = secret,
            CreatedAt = key.CreatedAt,
            RotatedAt = key.RotatedAt,
        }, ManagementJsonContext.Default.ProxyKeyCreated);
    }

    /// <summary>
    /// Yeni anahtar belgesi ve düz secret: <c>client_id</c> <c>pk-</c> + 32 küçük hex, secret 43 karakterlik base64url,
    /// özet <c>s1:</c> (K-034 (a)).
    /// </summary>
    internal static (ProxyKeyDocument Key, string Secret) NewKey(DateTimeOffset createdAt, DateTimeOffset? rotatedAt)
    {
        var secret = CredentialSecrets.NewSecret();
        return (new ProxyKeyDocument
        {
            ClientId = ProxyKeyDocument.ClientIdPrefix + CredentialSecrets.NewCredentialId(),
            SecretHash = CredentialSecrets.Hash(secret),
            CreatedAt = createdAt,
            RotatedAt = rotatedAt,
        }, secret);
    }

    private static DocumentWrite Write(string environment, string id, ProxyKeyDocument key) =>
        new(DocumentKinds.ProxyKey, environment, id, DocumentKinds.CurrentVersion, key.ToJson());

    private static string Target(string environment, string id) => DocumentKinds.ProxyKey + "/" + environment + "/" + id;

    private static Dictionary<string, object?> Details(ProxyKeyDocument key) => new() { ["client_id"] = key.ClientId };

    private static Task WriteAsync<T>(HttpContext context, int status, T value, JsonTypeInfo<T> typeInfo) =>
        ResourceResponses.WriteAsync(context, status, null, JsonSerializer.SerializeToUtf8Bytes(value, typeInfo));

    // Yol parametreleri ad kuralına göre denetlenmez; kaynak yoksa 404 döner. Boş değer hiçbir kaynağın adı değildir.
    private static (string Environment, string Id) Route(HttpContext context) =>
        (RouteValue(context, EnvironmentKey), RouteValue(context, IdKey));

    private static string RouteValue(HttpContext context, string key) =>
        context.Request.RouteValues[key] is string { Length: > 0 } value
            ? value
            : throw new ManagementProblemException(ManagementErrors.NotFound);

    private static ProxyKeyEndpoints Resolve(HttpContext context) =>
        context.RequestServices.GetRequiredService<ProxyKeyEndpoints>();
}
