using System.Text;
using System.Text.Json;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Common;
using AiConvertor.Api.Contracts.Environments;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.Api.Contracts.Problems;
using AiConvertor.ControlPlane.Audit;
using AiConvertor.ControlPlane.Consumers;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Hosting;
using AiConvertor.ControlPlane.Http;
using AiConvertor.ControlPlane.Sync;
using AiConvertor.ControlPlane.Tracing;
using AiConvertor.Core.Configuration;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Configuration;

/// <summary>
/// Ortam uçları (docs/yonetim-api.md "Ortamlar ve sistem ayarları"; MR-4). Gövde snapshot'taki <c>environment</c>
/// nesnesidir: Core'un katı parça okuyucusuyla okunur, <see cref="DraftValidation"/> ile doğrulanır ve kanonik biçimde
/// saklanıp döndürülür. Yazmalar If-Match ile korunur ve audit satırıyla aynı işlemde commit edilir. Liste öğeleri,
/// şablon varsa ortamın erişim adresini taşır (FR-12.1, <see cref="ControlPlaneOptions.AccessUrl"/>).
/// </summary>
internal sealed class EnvironmentEndpoints(
    IConfigStore store,
    EnvironmentRevisions revisions,
    CounterMerger counters,
    RevisionFeed feed,
    IdentitySetComposer identitySets,
    ControlPlaneOptions options,
    ILogger<EnvironmentEndpoints> logger)
{
    internal const string CreateAction = "environment.create";
    internal const string UpdateAction = "environment.update";
    internal const string DeleteAction = "environment.delete";
    internal const string NameMismatchMessage = "The name must match the resource name.";

    private const string RouteKey = "environment";
    private const string NamePath = "$.name";

    public static void Map(RouteGroupBuilder v1)
    {
        ArgumentNullException.ThrowIfNull(v1);
        v1.MapGet("/environments", context => Resolve(context).ListAsync(context));
        v1.MapPost("/environments", context => Resolve(context).CreateAsync(context));
        v1.MapGet("/environments/{environment}", context => Resolve(context).GetAsync(context));
        v1.MapPut("/environments/{environment}", context => Resolve(context).UpdateAsync(context));
        v1.MapDelete("/environments/{environment}", context => Resolve(context).DeleteAsync(context));
    }

    internal async Task ListAsync(HttpContext context)
    {
        var ct = context.RequestAborted;
        var items = new List<EnvironmentSummary>();
        await using (var transaction = await store.BeginAsync(StoreAccess.Read, ct))
        {
            // Depo listesi id'ye, yani ada göre ordinal sıralıdır.
            foreach (var stored in await transaction.ListDocumentsAsync(DocumentKinds.Environment, "", ct))
            {
                // Tip ve protokol ailesi snapshot'taki dize değerleridir; kanonik JSON'dan okunur.
                using var json = JsonDocument.Parse(SnapshotSerializer.SerializeEnvironment(ReadEnvironment(stored, logger)));
                var root = json.RootElement;
                items.Add(new EnvironmentSummary
                {
                    Name = stored.Id,
                    Type = root.GetProperty("type").GetString() ?? "",
                    ProtocolFamily = root.GetProperty("protocol_family").GetString() ?? "",
                    Revision = await revisions.GetActiveAsync(transaction, stored.Id, ct),
                    Etag = EntityTag.Format(stored.Version),
                    AccessUrl = options.AccessUrl(stored.Id),
                });
            }
        }

        var body = JsonSerializer.SerializeToUtf8Bytes(new ResourceList<EnvironmentSummary> { Items = items },
            ManagementJsonContext.Default.ResourceListEnvironmentSummary);
        await ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, null, body);
    }

    internal async Task CreateAsync(HttpContext context)
    {
        var body = await ManagementRequest.ReadBodyAsync(context);
        if (Check(body, null, out var environment) is { } problem)
        {
            throw problem;
        }

        var ct = context.RequestAborted;
        var name = environment!.Name;
        var canonical = SnapshotSerializer.SerializeEnvironment(environment);
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            if (!await transaction.TryInsertDocumentAsync(Write(name, canonical), ct))
            {
                throw new ManagementProblemException(ManagementErrors.AlreadyExists);
            }

            // Sayaç ortam silinse de korunur; yeni enkarnasyon yalnız bundan sonraki revizyonları görür (K-021).
            var meta = new EnvironmentMetaDocument { FirstRevision = await transaction.GetRevisionAsync(name, ct) + 1 };
            if (!await transaction.TryInsertDocumentAsync(new DocumentWrite(
                    DocumentKinds.EnvironmentMeta, "", name, DocumentKinds.CurrentVersion, meta.ToJson()), ct))
            {
                // Ortamsız enkarnasyon kaydı tutarsız bir depodur; eski revizyonlar görünmesin diye üzerine yazılmaz.
                throw new InvalidOperationException("An environment meta document exists without its environment.");
            }

            // Her ortamın nesli ≥ 1'dir: kimlik bilgisi olmayan ortamda da Worker boş kümeyi çekip etkinleştirir ve kimlik
            // politikaları süresiz 503 yerine 401 döner. Silinip yeniden oluşturulan ortam kaldığı yerden sayar (K-028 (a),
            // K-021 emsali).
            await IdentityGenerations.BumpAsync(transaction, name, ct);
            await AuditLog.AppendAsync(transaction, context, CreateAction, Target(name), Details(1), ct);
            await transaction.CommitAsync(ct);
        }

        // Kimlik mutasyonları gibi sinyal commit'ten sonradır; bekleyen akış yoksa etkisizdir.
        feed.Signal(name);
        context.Response.Headers.Location = "/v1/environments/" + name;
        await ResourceResponses.WriteAsync(context, StatusCodes.Status201Created, 1, canonical);
    }

    internal async Task GetAsync(HttpContext context)
    {
        var name = RouteName(context);
        var ct = context.RequestAborted;
        StoredDocument? stored;
        await using (var transaction = await store.BeginAsync(StoreAccess.Read, ct))
        {
            stored = await transaction.GetDocumentAsync(DocumentKinds.Environment, "", name, ct);
        }

        if (stored is null)
        {
            throw new ManagementProblemException(ManagementErrors.NotFound);
        }

        await ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, stored.Version,
            SnapshotSerializer.SerializeEnvironment(ReadEnvironment(stored, logger)));
    }

    internal async Task UpdateAsync(HttpContext context)
    {
        var name = RouteName(context);
        var body = await ManagementRequest.ReadBodyAsync(context);

        // Gövde kilitten önce okunup doğrulanır; hatası 404 ve ön koşul denetimlerinden sonra bildirilir.
        var problem = Check(body, name, out var environment);
        var canonical = environment is null ? [] : SnapshotSerializer.SerializeEnvironment(environment);
        var ct = context.RequestAborted;
        long version;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            var stored = await GetForWriteAsync(transaction, context, name, ct);
            if (problem is not null)
            {
                throw problem;
            }

            version = await transaction.TryUpdateDocumentAsync(Write(name, canonical), stored.Version, ct)
                ?? throw new ManagementProblemException(ManagementErrors.PreconditionFailed);
            await AuditLog.AppendAsync(transaction, context, UpdateAction, Target(name), Details(version), ct);
            await transaction.CommitAsync(ct);
        }

        await ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, version, canonical);
    }

    internal async Task DeleteAsync(HttpContext context)
    {
        var name = RouteName(context);
        var ct = context.RequestAborted;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            var stored = await GetForWriteAsync(transaction, context, name, ct);
            // Dağıtım kaydı ya da kayıtlı Worker varsa ortam silinmez. Worker'lar önce iptal edilir: aynı adla yeniden
            // oluşturulan ortam eski kimlikleri kabul etmemelidir (MR-4, K-021 enkarnasyonu).
            if ((await transaction.ListDocumentsAsync(DocumentKinds.Deployment, name, ct)).Count > 0
                || (await transaction.ListDocumentsAsync(DocumentKinds.Worker, name, ct)).Count > 0)
            {
                throw new ManagementProblemException(ManagementErrors.InUse);
            }

            if (!await transaction.TryDeleteDocumentAsync(DocumentKinds.Environment, "", name, stored.Version, ct))
            {
                throw new ManagementProblemException(ManagementErrors.PreconditionFailed);
            }

            // Revizyonlar ve revizyon sayacı korunur; yeniden oluşturulan ortam onları enkarnasyon kuralıyla görmez.
            await transaction.TryDeleteDocumentAsync(DocumentKinds.EnvironmentMeta, "", name, null, ct);
            foreach (var variable in await transaction.ListDocumentsAsync(DocumentKinds.Variable, name, ct))
            {
                await transaction.TryDeleteDocumentAsync(DocumentKinds.Variable, name, variable.Id, null, ct);
            }

            // Ortamın kayıt token'ları da silinir; yeniden oluşturulan ortama eski token'la kayıt olunamaz.
            foreach (var token in await transaction.ListDocumentsAsync(DocumentKinds.EnrollmentToken, "", ct))
            {
                if (string.Equals(EnrollmentTokenDocument.Read(token, logger).Environment, name, StringComparison.Ordinal))
                {
                    await transaction.TryDeleteDocumentAsync(DocumentKinds.EnrollmentToken, "", token.Id, null, ct);
                }
            }

            // Sayaçlar ve imleçler de silinir: yeniden oluşturulan ortam eski kota pencerelerini görmez (MR-4, K-021).
            await transaction.DeleteEnvironmentCountersAsync(name, ct);

            // İmza anahtarları silinir; kimlik nesli ise revizyon sayacı gibi korunur ve identity_meta belgesi varsa
            // (nesil > 0) 1 artar, yoksa belge yazılmaz: yeniden oluşturulan ortamın kimlik kümesi eski enkarnasyonunkiyle
            // aynı nesli taşımaz (K-021 emsali, K-028 (a)).
            foreach (var key in await transaction.ListDocumentsAsync(DocumentKinds.SigningKey, name, ct))
            {
                await transaction.TryDeleteDocumentAsync(DocumentKinds.SigningKey, name, key.Id, null, ct);
            }

            // Ortamın kimlik bilgileri de silinir; tüketiciler ortamlar üstü olduğu için kalır (K-028 (b)). Aynı adla
            // yeniden oluşturulan ortamda eski kimlik bilgileri görünmez ve geçmez.
            foreach (var set in await transaction.ListDocumentsAsync(DocumentKinds.CredentialSet, name, ct))
            {
                await transaction.TryDeleteDocumentAsync(DocumentKinds.CredentialSet, name, set.Id, null, ct);
            }

            // Ortamın proxy key'leri de silinir (K-034 (b)); yeniden oluşturulan ortamda eski anahtar görünmez.
            foreach (var key in await transaction.ListDocumentsAsync(DocumentKinds.ProxyKey, name, ct))
            {
                await transaction.TryDeleteDocumentAsync(DocumentKinds.ProxyKey, name, key.Id, null, ct);
            }

            if (await IdentityGenerations.ReadAsync(transaction, name, ct) > 0)
            {
                await IdentityGenerations.BumpAsync(transaction, name, ct);
            }

            // İzleme belgesi silinmez: oturum kapanır ve belirteç artar; yeniden kurulan ortamın oturumu eski belirteçle
            // karışmaz (K-036 (e), K-021 emsali).
            await TracingSessions.CloseAsync(transaction, name, logger, ct);

            await AuditLog.AppendAsync(transaction, context, DeleteAction, Target(name), Details(stored.Version), ct);
            await transaction.CommitAsync(ct);
        }

        counters.Forget(name);

        // Önbellekteki küme eski enkarnasyonundur; nesil arttığı için zaten sunulmaz, giriş yalnız belleği bırakmak için
        // silinir.
        identitySets.Forget(name);

        // Silme etkin revizyonu, kimlik malzemesini ve izleme oturumunu değiştirir; bekleyen akış ve yoklamalar yeniden
        // okusun.
        feed.Signal(name);
        context.Response.StatusCode = StatusCodes.Status204NoContent;
    }

    /// <summary>
    /// Depodaki ortam belgesini katı okur. Sürüm farklıysa ya da içerik okunamıyorsa fırlatır (fail-closed, istekte
    /// 500); mesaj belge içeriğini taşımaz.
    /// </summary>
    internal static EnvironmentDefinition ReadEnvironment(StoredDocument stored, ILogger logger)
    {
        ArgumentNullException.ThrowIfNull(stored);
        DocumentKinds.EnsureSchemaVersion(stored, SnapshotSerializer.CurrentSchemaVersion, logger);
        return SnapshotSerializer.TryDeserializeEnvironment(Encoding.UTF8.GetBytes(stored.Json), out var environment, out _)
            ? environment
            : throw new InvalidOperationException("The stored environment document is not valid.");
    }

    /// <summary>
    /// Gövdeyi okur ve doğrular; sorun yoksa null. Okuma hatası 400 ERR-601, doğrulama hatası 422 ERR-602'dir.
    /// <paramref name="resourceName"/> verilmişse (güncelleme) gövdedeki ad ona eşit olmalıdır; ad uyuşmazlığı
    /// <c>$.name</c>'in tek hatasıdır, çünkü var olan ortamın adı geçerlidir ve farklı her ad zaten uyuşmazdır.
    /// </summary>
    internal static ManagementProblemException? Check(
        ReadOnlySpan<byte> body, string? resourceName, out EnvironmentDefinition? environment)
    {
        if (!SnapshotSerializer.TryDeserializeEnvironment(body, out environment, out var error))
        {
            return ManagementRequest.InvalidJson(error);
        }

        var errors = DraftValidation.ValidateEnvironment(environment);
        if (resourceName is not null && !string.Equals(environment.Name, resourceName, StringComparison.Ordinal))
        {
            errors =
            [
                new ProblemError { Path = NamePath, Code = ConfigErrorCodes.InvalidValue, Message = NameMismatchMessage },
                .. errors.Where(e => !string.Equals(e.Path, NamePath, StringComparison.Ordinal)),
            ];
        }

        return errors.Count > 0 ? new ManagementProblemException(ManagementErrors.ValidationFailed, errors) : null;
    }

    // Yazma işleminde sıra: ortam yoksa 404, sonra If-Match (428, 412).
    private static async Task<StoredDocument> GetForWriteAsync(
        IConfigTransaction transaction, HttpContext context, string name, CancellationToken ct)
    {
        var stored = await transaction.GetDocumentAsync(DocumentKinds.Environment, "", name, ct)
            ?? throw new ManagementProblemException(ManagementErrors.NotFound);
        ResourceResponses.EnsureMatch(EntityTag.Evaluate(context.Request, stored.Version));
        return stored;
    }

    // Yol parametresi ad kuralına göre denetlenmez; belge yoksa 404 döner. Boş değer hiçbir belgenin adı değildir.
    private static string RouteName(HttpContext context) =>
        context.Request.RouteValues[RouteKey] is string { Length: > 0 } name
            ? name
            : throw new ManagementProblemException(ManagementErrors.NotFound);

    private static DocumentWrite Write(string name, byte[] canonical) => new(
        DocumentKinds.Environment, "", name, SnapshotSerializer.CurrentSchemaVersion, Encoding.UTF8.GetString(canonical));

    private static string Target(string name) => DocumentKinds.Environment + "/" + name;

    private static Dictionary<string, object?> Details(long version) => new() { ["version"] = version };

    private static EnvironmentEndpoints Resolve(HttpContext context) =>
        context.RequestServices.GetRequiredService<EnvironmentEndpoints>();
}

/// <summary>Yapılandırma kaynaklarının ortak yanıt kuralları: If-Match sonucu ve ETag'li JSON gövde.</summary>
internal static class ResourceResponses
{
    /// <summary><see cref="WriteSlicedAsync"/> diliminin en büyük boyutu (64 KiB).</summary>
    internal const int SliceBytes = 64 * 1024;

    private const string JsonContentType = "application/json; charset=utf-8";

    /// <summary>Eşleşmeyen If-Match'i hataya çevirir: yoksa 428 ERR-606, farklıysa 412 ERR-605.</summary>
    public static void EnsureMatch(EntityTagMatch match)
    {
        switch (match)
        {
            case EntityTagMatch.Missing:
                throw new ManagementProblemException(ManagementErrors.PreconditionRequired);
            case EntityTagMatch.Mismatch:
                throw new ManagementProblemException(ManagementErrors.PreconditionFailed);
        }
    }

    /// <summary>Durumu, verilmişse <c>ETag</c>'i ve JSON gövdeyi yazar.</summary>
    public static Task WriteAsync(HttpContext context, int status, long? version, byte[] body)
    {
        if (version is { } value)
        {
            context.Response.Headers.ETag = EntityTag.Format(value);
        }

        return StartJson(context, status, body).WriteAsync(body, context.RequestAborted).AsTask();
    }

    /// <summary>
    /// Durumu ve JSON gövdeyi en çok <see cref="SliceBytes"/> baytlık dilimlerle, her dilimi bekleyerek yazar. Büyük ve
    /// paylaşılan gövde içindir: sunucu tek yazımın tamamını bağlantının arabelleğine kopyalar; dilimle, yavaş okunan
    /// bağlantı gövdenin kopyasını değil bir dilimi tutar.
    /// </summary>
    public static async Task WriteSlicedAsync(HttpContext context, int status, byte[] body)
    {
        var stream = StartJson(context, status, body);
        for (var offset = 0; offset < body.Length; offset += SliceBytes)
        {
            await stream.WriteAsync(body.AsMemory(offset, Math.Min(SliceBytes, body.Length - offset)),
                context.RequestAborted);
        }
    }

    // Durum ve gövde başlıkları; iki yazım biçiminde aynıdır. Yanıtın gövde akışı döner.
    private static Stream StartJson(HttpContext context, int status, byte[] body)
    {
        var response = context.Response;
        response.StatusCode = status;
        response.ContentType = JsonContentType;
        response.ContentLength = body.Length;
        return response.Body;
    }
}
