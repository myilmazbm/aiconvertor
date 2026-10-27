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
/// <c>POST /v1/proxies/import</c> (işlem 29; FR-1.2, docs/yonetim-api.md "İçe aktarma"): OpenAPI 3.x ya da Swagger 2.0
/// belgesinden yeni bir proxy taslağı oluşturur. Belge istekte ya da URL'dedir; URL
/// <see cref="ImportSourceFetcher"/> ile çekilir. Kaynağın alınması ve ayrıştırılması bir içe aktarma yuvasında
/// (<see cref="ImportSlots"/>) yapılır; yuva yoksa 503 ERR-813 döner. Üretilen taslak
/// <see cref="DraftValidation.ValidateProxy"/> ile doğrulanır, kanonik biçimde saklanır ve audit satırıyla aynı işlemde
/// commit edilir. Var olan taslak güncellenmez; güncelleme <c>PUT /v1/proxies/{id}</c> iledir.
/// </summary>
internal sealed class ImportEndpoints(
    IConfigStore store, ImportSourceFetcher fetcher, ImportSlots slots, ILogger<ImportEndpoints> logger)
{
    internal const string ImportAction = "proxy.import";

    /// <summary>Yuva yokken (503 ERR-813) yanıtın <c>Retry-After</c> süresi.</summary>
    internal static readonly TimeSpan BusyRetryAfter = TimeSpan.FromSeconds(1);

    internal const string ProxyIdMessage = "Value must be 1-64 characters of a-z, 0-9 or '-'.";
    internal const string SourceMessage = "Exactly one of url and content must be provided.";
    internal const string ContentMessage = "Content must be at most 5 MiB (UTF-8).";
    internal const string UrlMessage = "URL must be an absolute http or https URL without user information.";
    internal const string TargetsMessage = "Targets must have 1-64 entries.";

    public static void Map(RouteGroupBuilder v1)
    {
        ArgumentNullException.ThrowIfNull(v1);
        v1.MapPost("/proxies/import", context => Resolve(context).ImportAsync(context));
    }

    internal async Task ImportAsync(HttpContext context)
    {
        var request = await ManagementRequest.ReadDtoAsync(context, ManagementJsonContext.Default.ProxyImportRequest,
            ManagementRequestLimits.ImportBodyBytes);
        var url = Validate(request);
        var id = request.ProxyId;
        var ct = context.RequestAborted;

        // Var olan kimlik ağa çıkmadan reddedilir; son yazımda yeniden denetlenir. Doğrulamanın global politika listesi
        // aynı okumada alınır.
        IReadOnlyList<PolicyDefinition> globalPolicies;
        await using (var transaction = await store.BeginAsync(StoreAccess.Read, ct))
        {
            if (await transaction.GetDocumentAsync(DocumentKinds.Proxy, "", id, ct) is not null)
            {
                throw new ManagementProblemException(ManagementErrors.AlreadyExists);
            }

            var stored = await transaction.GetDocumentAsync(
                DocumentKinds.Settings, "", SystemSettingsEndpoints.GlobalPolicies.Id, ct);
            globalPolicies = SystemSettingsEndpoints.Read(stored, SystemSettingsEndpoints.GlobalPolicies, logger);
        }

        // Yuva yoksa kaynak çekilmez ve audit yazılmaz; kabul beklemez. 400, 409 ve 422 yanıtları yuva almaz.
        if (!slots.TryEnter())
        {
            throw new ManagementProblemException(ManagementErrors.ImportBusy, retryAfter: BusyRetryAfter);
        }

        var imported = await ImportInSlotAsync(request, url, ct);
        var errors = DraftValidation.ValidateProxy(imported.Proxy, globalPolicies);
        if (errors.Count > 0)
        {
            throw new ManagementProblemException(ManagementErrors.ValidationFailed, errors);
        }

        var canonical = SnapshotSerializer.SerializeProxy(imported.Proxy);
        var endpointCount = imported.Proxy.Endpoints.Count;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            var write = new DocumentWrite(DocumentKinds.Proxy, "", id, SnapshotSerializer.CurrentSchemaVersion,
                Encoding.UTF8.GetString(canonical));
            if (!await transaction.TryInsertDocumentAsync(write, ct))
            {
                throw new ManagementProblemException(ManagementErrors.AlreadyExists);
            }

            await AuditLog.AppendAsync(transaction, context, ImportAction, DocumentKinds.Proxy + "/" + id,
                Details(url, endpointCount), ct);
            await transaction.CommitAsync(ct);
        }

        context.Response.Headers.Location = "/v1/proxies/" + id;
        var body = JsonSerializer.SerializeToUtf8Bytes(
            new ProxyImportResult
            {
                Id = id,
                Etag = EntityTag.Format(1),
                SpecificationVersion = imported.SpecificationVersion,
                EndpointCount = endpointCount,
            },
            ManagementJsonContext.Default.ProxyImportResult);
        await ResourceResponses.WriteAsync(context, StatusCodes.Status201Created, 1, body);
    }

    /// <summary>
    /// İstek kurallarını sırayla uygular (422 ERR-602, ilk hatada durur): <c>proxy_id</c> kimlik kuralı, <c>source</c>'ta
    /// <c>url</c> ve <c>content</c>'ten tam biri, <c>content</c> en çok 5 MiB, <c>url</c> userinfo'suz mutlak http/https,
    /// <c>targets</c> 1–64 öğe. URL kaynağında URL'yi döndürür.
    /// </summary>
    internal static Uri? Validate(ProxyImportRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!ConfigNames.IsIdentifier(request.ProxyId))
        {
            throw Invalid("$.proxy_id", ConfigErrorCodes.InvalidValue, ProxyIdMessage);
        }

        var source = request.Source;
        if ((source.Url is null) == (source.Content is null))
        {
            throw Invalid("$.source", ConfigErrorCodes.InvalidValue, SourceMessage);
        }

        Uri? url = null;
        if (source.Content is { } content)
        {
            // Karakter sayısı bayt sayısının alt sınırıdır: sınırın çok üstündeki metin kodlanmadan reddedilir.
            if (content.Length > ManagementRequestLimits.ImportContentBytes
                || Encoding.UTF8.GetByteCount(content) > ManagementRequestLimits.ImportContentBytes)
            {
                throw Invalid("$.source.content", ConfigErrorCodes.OutOfRange, ContentMessage);
            }
        }
        else if (!ImportSourceFetcher.TryParseUrl(source.Url!, out url))
        {
            throw Invalid("$.source.url", ConfigErrorCodes.InvalidUrl, UrlMessage);
        }

        if (request.Targets is { Count: 0 or > ManagementRequestLimits.ImportTargets })
        {
            throw Invalid("$.targets", ConfigErrorCodes.OutOfRange, TargetsMessage);
        }

        return url;
    }

    // Çekimin ve ayrıştırmanın tamponları (belge baytları, kütüphanenin ağacı) yalnız bu çağrıdadır: yuva bırakılınca
    // kapsam dışıdır. Doğrulama ve yazma yuvasızdır. Yuva her sonuçta (taslak, ERR-804/805/806, iptal, beklenmeyen
    // istisna) bırakılır.
    private async Task<ImportedProxy> ImportInSlotAsync(ProxyImportRequest request, Uri? url, CancellationToken ct)
    {
        try
        {
            var source = url is null
                ? Encoding.UTF8.GetBytes(request.Source.Content!)
                : await fetcher.FetchAsync(url, ct);
            return ProxyImporter.Import(source, request);
        }
        finally
        {
            slots.Release();
        }
    }

    // URL'nin yolu ve sorgusu ile içerik audit'e yazılmaz.
    private static Dictionary<string, object?> Details(Uri? url, int endpointCount)
    {
        var details = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["source"] = url is null ? "content" : "url",
            ["endpoints"] = endpointCount,
        };
        if (url is not null)
        {
            details["host"] = url.Host;
        }

        return details;
    }

    private static ManagementProblemException Invalid(string path, string code, string message) =>
        new(ManagementErrors.ValidationFailed, [new ProblemError { Path = path, Code = code, Message = message }]);

    private static ImportEndpoints Resolve(HttpContext context) =>
        context.RequestServices.GetRequiredService<ImportEndpoints>();
}
