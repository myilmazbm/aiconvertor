using System.Text;
using System.Text.Json;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Common;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.Api.Contracts.Problems;
using AiConvertor.Api.Contracts.Proxies;
using AiConvertor.ControlPlane.Audit;
using AiConvertor.ControlPlane.Configuration;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Http;
using AiConvertor.Core.Configuration;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Proxies;

/// <summary>
/// Proxy taslağı uçları (docs/yonetim-api.md "Proxy'ler"; FR-1.1, FR-20.6). Gövde snapshot'taki <c>ApiProxy</c>
/// nesnesidir: Core'un katı parça okuyucusuyla okunur, <see cref="DraftValidation.ValidateProxy"/> ile mevcut global
/// politikalara karşı doğrulanır ve kanonik biçimde saklanıp döndürülür. Taslak ortamdan bağımsızdır; dağıtılmış taslak
/// silinemez. Yazmalar If-Match ile korunur ve audit satırıyla aynı işlemde commit edilir.
/// </summary>
internal sealed class ProxyEndpoints(IConfigStore store, ILogger<ProxyEndpoints> logger)
{
    internal const string CreateAction = "proxy.create";
    internal const string UpdateAction = "proxy.update";
    internal const string DeleteAction = "proxy.delete";
    internal const string IdMismatchMessage = "The id must match the resource id.";
    internal const string ProxyKeyMessage = "proxy_key is managed by the proxy-key endpoints.";

    private const string RouteKey = "id";
    private const string IdPath = "$.id";
    private const string ProxyKeyPath = "$.proxy_key";

    public static void Map(RouteGroupBuilder v1)
    {
        ArgumentNullException.ThrowIfNull(v1);
        v1.MapGet("/proxies", context => Resolve(context).ListAsync(context));
        v1.MapPost("/proxies", context => Resolve(context).CreateAsync(context));
        v1.MapGet("/proxies/{id}", context => Resolve(context).GetAsync(context));
        v1.MapPut("/proxies/{id}", context => Resolve(context).UpdateAsync(context));
        v1.MapDelete("/proxies/{id}", context => Resolve(context).DeleteAsync(context));
    }

    internal async Task ListAsync(HttpContext context)
    {
        var ct = context.RequestAborted;
        var items = new List<ProxySummary>();
        await using (var transaction = await store.BeginAsync(StoreAccess.Read, ct))
        {
            // Depo listesi önce ortama, sonra id'ye göre ordinal sıralıdır; her proxy'nin kayıtları ortam sırasıyla gelir.
            var deployments = new Dictionary<string, List<ProxyDeploymentRef>>(StringComparer.Ordinal);
            foreach (var stored in await transaction.ListDocumentsAsync(DocumentKinds.Deployment, null, ct))
            {
                var deployment = DeploymentDocument.Read(stored, logger);
                if (!deployments.TryGetValue(stored.Id, out var proxyDeployments))
                {
                    deployments.Add(stored.Id, proxyDeployments = []);
                }

                proxyDeployments.Add(new ProxyDeploymentRef
                {
                    Environment = stored.Environment,
                    Revision = deployment.Revision,
                    ProxyVersion = deployment.ProxyVersion,
                });
            }

            foreach (var stored in await transaction.ListDocumentsAsync(DocumentKinds.Proxy, "", ct))
            {
                var proxy = ReadProxy(stored, logger);

                // Tür snapshot'taki dize değeridir; kanonik JSON'dan okunur.
                using var json = JsonDocument.Parse(SnapshotSerializer.SerializeProxy(proxy));
                items.Add(new ProxySummary
                {
                    Id = stored.Id,
                    Name = proxy.Name,
                    Type = json.RootElement.GetProperty("type").GetString() ?? "",
                    BasePath = proxy.BasePath,
                    Etag = EntityTag.Format(stored.Version),
                    Version = stored.Version,
                    Deployments = deployments.GetValueOrDefault(stored.Id) ?? [],
                });
            }
        }

        var body = JsonSerializer.SerializeToUtf8Bytes(new ResourceList<ProxySummary> { Items = items },
            ManagementJsonContext.Default.ResourceListProxySummary);
        await ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, null, body);
    }

    internal async Task CreateAsync(HttpContext context)
    {
        var body = await ManagementRequest.ReadBodyAsync(context);
        var ct = context.RequestAborted;
        var globalPolicies = await ReadGlobalPoliciesAsync(ct);
        if (Check(body, null, globalPolicies, out var proxy) is { } problem)
        {
            throw problem;
        }

        var id = proxy!.Id;
        var canonical = SnapshotSerializer.SerializeProxy(proxy);
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            if (!await transaction.TryInsertDocumentAsync(Write(id, canonical), ct))
            {
                throw new ManagementProblemException(ManagementErrors.AlreadyExists);
            }

            await AuditLog.AppendAsync(transaction, context, CreateAction, Target(id), Details(1), ct);
            await transaction.CommitAsync(ct);
        }

        context.Response.Headers.Location = "/v1/proxies/" + id;
        await ResourceResponses.WriteAsync(context, StatusCodes.Status201Created, 1, canonical);
    }

    internal async Task GetAsync(HttpContext context)
    {
        var id = RouteId(context);
        var ct = context.RequestAborted;
        StoredDocument? stored;
        await using (var transaction = await store.BeginAsync(StoreAccess.Read, ct))
        {
            stored = await transaction.GetDocumentAsync(DocumentKinds.Proxy, "", id, ct);
        }

        if (stored is null)
        {
            throw new ManagementProblemException(ManagementErrors.NotFound);
        }

        await ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, stored.Version,
            SnapshotSerializer.SerializeProxy(ReadProxy(stored, logger)));
    }

    internal async Task UpdateAsync(HttpContext context)
    {
        var id = RouteId(context);
        var body = await ManagementRequest.ReadBodyAsync(context);
        var ct = context.RequestAborted;

        // Gövde kilitten önce okunup doğrulanır; hatası 404 ve ön koşul denetimlerinden sonra bildirilir.
        var globalPolicies = await ReadGlobalPoliciesAsync(ct);
        var problem = Check(body, id, globalPolicies, out var proxy);
        var canonical = proxy is null ? [] : SnapshotSerializer.SerializeProxy(proxy);
        long version;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            var stored = await GetForWriteAsync(transaction, context, id, ct);
            if (problem is not null)
            {
                throw problem;
            }

            version = await transaction.TryUpdateDocumentAsync(Write(id, canonical), stored.Version, ct)
                ?? throw new ManagementProblemException(ManagementErrors.PreconditionFailed);
            await AuditLog.AppendAsync(transaction, context, UpdateAction, Target(id), Details(version), ct);
            await transaction.CommitAsync(ct);
        }

        await ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, version, canonical);
    }

    internal async Task DeleteAsync(HttpContext context)
    {
        var id = RouteId(context);
        var ct = context.RequestAborted;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            var stored = await GetForWriteAsync(transaction, context, id, ct);

            // Kayıtlar tüm ortamlarda aranır: bir ortamda etkin revizyondaki proxy'nin taslağı silinemez.
            foreach (var deployment in await transaction.ListDocumentsAsync(DocumentKinds.Deployment, null, ct))
            {
                if (string.Equals(deployment.Id, id, StringComparison.Ordinal))
                {
                    throw new ManagementProblemException(ManagementErrors.InUse);
                }
            }

            if (!await transaction.TryDeleteDocumentAsync(DocumentKinds.Proxy, "", id, stored.Version, ct))
            {
                throw new ManagementProblemException(ManagementErrors.PreconditionFailed);
            }

            // Proxy key'ler (K-034 (b)) bütün ortamlarda silinir: aynı kimlikle yeniden oluşturulan proxy eski anahtarı
            // devralmaz. Anahtar yalnız var olan ortamda bulunur (ortam silme anahtarlarını da siler); bu yüzden yazıcı
            // kilidi altında bütün ortamların anahtarları okunmaz, ortam başına tek anahtar silinir (6cM-9).
            foreach (var environment in await transaction.ListDocumentsAsync(DocumentKinds.Environment, "", ct))
            {
                await transaction.TryDeleteDocumentAsync(DocumentKinds.ProxyKey, environment.Id, id, null, ct);
            }

            await AuditLog.AppendAsync(transaction, context, DeleteAction, Target(id), Details(stored.Version), ct);
            await transaction.CommitAsync(ct);
        }

        context.Response.StatusCode = StatusCodes.Status204NoContent;
    }

    /// <summary>
    /// Depodaki proxy belgesini katı okur. Sürüm farklıysa ya da içerik okunamıyorsa fırlatır (fail-closed, istekte
    /// 500); mesaj belge içeriğini taşımaz.
    /// </summary>
    internal static ApiProxy ReadProxy(StoredDocument stored, ILogger logger)
    {
        ArgumentNullException.ThrowIfNull(stored);
        DocumentKinds.EnsureSchemaVersion(stored, SnapshotSerializer.CurrentSchemaVersion, logger);
        return SnapshotSerializer.TryDeserializeProxy(Encoding.UTF8.GetBytes(stored.Json), out var proxy, out _)
            ? proxy
            : throw new InvalidOperationException("The stored proxy document is not valid.");
    }

    /// <summary>
    /// Gövdeyi okur ve <paramref name="globalPolicies"/> bağlamında doğrular; sorun yoksa null. Okuma hatası 400
    /// ERR-601, doğrulama hatası 422 ERR-602'dir. <paramref name="resourceId"/> verilmişse (güncelleme) gövdedeki id ona
    /// eşit olmalıdır; uyuşmazlık <c>$.id</c>'nin tek hatasıdır, çünkü var olan taslağın id'si geçerlidir. Gövdedeki
    /// <c>proxy_key</c> (K-034 (f)) <c>$.proxy_key</c>'in tek hatasıdır: alanı kontrol düzlemi doldurur.
    /// </summary>
    internal static ManagementProblemException? Check(ReadOnlySpan<byte> body, string? resourceId,
        IReadOnlyList<PolicyDefinition> globalPolicies, out ApiProxy? proxy)
    {
        if (!SnapshotSerializer.TryDeserializeProxy(body, out proxy, out var error))
        {
            return ManagementRequest.InvalidJson(error);
        }

        var errors = DraftValidation.ValidateProxy(proxy, globalPolicies);
        if (proxy.ProxyKey is not null)
        {
            // Alan belgenin son alanıdır; hatası belge sırasında sondadır ve alt alanların biçim hataları düşer.
            errors =
            [
                .. errors.Where(e => DraftValidation.Rebase(e.Path, ProxyKeyPath) is null),
                new ProblemError { Path = ProxyKeyPath, Code = ConfigErrorCodes.InvalidValue, Message = ProxyKeyMessage },
            ];
        }

        if (resourceId is not null && !string.Equals(proxy.Id, resourceId, StringComparison.Ordinal))
        {
            errors =
            [
                new ProblemError { Path = IdPath, Code = ConfigErrorCodes.InvalidValue, Message = IdMismatchMessage },
                .. errors.Where(e => !string.Equals(e.Path, IdPath, StringComparison.Ordinal)),
            ];
        }

        return errors.Count > 0 ? new ManagementProblemException(ManagementErrors.ValidationFailed, errors) : null;
    }

    // Global politikalar ayrı bir okumada alınır: doğrulama yazma kilidinin dışında kalır. Başvuru bütünlüğü zaten kayıtta
    // korunmaz (politika sonradan silinebilir); dağıtım doğrulaması birleşik snapshot'ı yeniden denetler.
    private async Task<IReadOnlyList<PolicyDefinition>> ReadGlobalPoliciesAsync(CancellationToken ct)
    {
        await using var transaction = await store.BeginAsync(StoreAccess.Read, ct);
        var stored = await transaction.GetDocumentAsync(
            DocumentKinds.Settings, "", SystemSettingsEndpoints.GlobalPolicies.Id, ct);
        return SystemSettingsEndpoints.Read(stored, SystemSettingsEndpoints.GlobalPolicies, logger);
    }

    // Yazma işleminde sıra: taslak yoksa 404, sonra If-Match (428, 412).
    private static async Task<StoredDocument> GetForWriteAsync(
        IConfigTransaction transaction, HttpContext context, string id, CancellationToken ct)
    {
        var stored = await transaction.GetDocumentAsync(DocumentKinds.Proxy, "", id, ct)
            ?? throw new ManagementProblemException(ManagementErrors.NotFound);
        ResourceResponses.EnsureMatch(EntityTag.Evaluate(context.Request, stored.Version));
        return stored;
    }

    // Yol parametresi kimlik kuralına göre denetlenmez; belge yoksa 404 döner. Boş değer hiçbir belgenin id'si değildir.
    private static string RouteId(HttpContext context) =>
        context.Request.RouteValues[RouteKey] is string { Length: > 0 } id
            ? id
            : throw new ManagementProblemException(ManagementErrors.NotFound);

    private static DocumentWrite Write(string id, byte[] canonical) => new(
        DocumentKinds.Proxy, "", id, SnapshotSerializer.CurrentSchemaVersion, Encoding.UTF8.GetString(canonical));

    private static string Target(string id) => DocumentKinds.Proxy + "/" + id;

    private static Dictionary<string, object?> Details(long version) => new() { ["version"] = version };

    private static ProxyEndpoints Resolve(HttpContext context) =>
        context.RequestServices.GetRequiredService<ProxyEndpoints>();
}
