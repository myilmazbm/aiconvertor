using System.Globalization;
using AiConvertor.ControlPlane.Consumers;
using AiConvertor.Core.Sync;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;

namespace AiConvertor.ControlPlane.Sync;

/// <summary>
/// <c>GET /internal/sync/v1/identity</c> (docs/senkron-protokolu.md "Kimlik kümesi"): Worker'ın ortamının kimlik kümesi,
/// gzip ve ETag <c>"&lt;nesil&gt;"</c>. Ortam yönlendiricinin doğruladığı sertifikadandır; Worker yalnız kendi ortamının
/// kümesini alır (MR-4). Gövde <see cref="IdentitySetComposer"/>'ın önbelleğindeki baytlardır; istek başına kopya yoktur.
/// Worker desteklediği en yüksek şema sürümünü <c>schema</c> sorgu parametresiyle bildirir (K-028 (i) notu).
/// </summary>
internal sealed class IdentityEndpoint(IConfigStore store, IdentitySetComposer composer)
{
    /// <summary>Worker'ın desteklediği en yüksek kimlik kümesi şema sürümünü taşıyan sorgu parametresi.</summary>
    internal const string SchemaKey = "schema";

    /// <summary>Uç: Worker sertifikası ister; gövde beklenmez.</summary>
    public InternalEndpoint Endpoint => new(HttpMethods.Get, SyncProtocol.IdentityPath, RequiresWorker: true, GetAsync);

    /// <summary>
    /// Kontrol düzleminin üretebildiği en düşük şema sürümü; bugün 1'dir ve 409 dalına erişilemez. Birim testi dalı
    /// sınamak için yükseltir.
    /// </summary>
    internal int LowestSchemaVersion { get; init; } = 1;

    /// <summary>
    /// Sıra: <c>schema</c> (geçersizse 400 <c>invalid_request</c>; <see cref="LowestSchemaVersion"/>'dan küçükse 409
    /// <c>schema_version_unsupported</c>), güncel nesil (0 ise 404 <c>not_found</c>), <c>If-None-Match</c> (304),
    /// bileşim (sınır aşımında 500 <c>internal_error</c>), 200 gzip gövde. ETag gövdenin nesli; güncel nesilden büyük
    /// olabilir, küçük olamaz.
    /// </summary>
    internal async Task GetAsync(InternalRequest request)
    {
        var context = request.Http;
        var worker = request.Worker ?? throw new InvalidOperationException("The identity endpoint requires a worker.");
        if (!TryParseSchema(context.Request.Query[SchemaKey], out var schema))
        {
            await SyncResponses.WriteErrorAsync(context, SyncErrorCodes.InvalidRequest);
            return;
        }

        // Yanıt min(schema, IdentitySetRules.SchemaVersion) sürümündedir. Bugün tek sürüm (1) vardır: bileşim, gövde ve
        // ETag sürümden bağımsızdır; v2 ve indirgeme dönüştürücüsü kümenin şemasını değiştiren görevle gelir.
        if (schema < LowestSchemaVersion)
        {
            await SyncResponses.WriteErrorAsync(context, SyncErrorCodes.SchemaVersionUnsupported);
            return;
        }

        var ct = context.RequestAborted;
        long generation;
        await using (var read = await store.BeginAsync(StoreAccess.Read, ct))
        {
            generation = await IdentityGenerations.ReadAsync(read, worker.Environment, ct);
        }

        if (generation == 0)
        {
            await SyncResponses.WriteErrorAsync(context, SyncErrorCodes.NotFound);
            return;
        }

        var response = context.Response;
        var etag = SyncEndpoints.EntityTag(generation);
        if (SyncEndpoints.Matches(context.Request.Headers.IfNoneMatch, etag))
        {
            response.StatusCode = StatusCodes.Status304NotModified;
            response.Headers.ETag = etag;
            response.Headers.CacheControl = SyncResponses.NoStore;
            return;
        }

        var body = await composer.GetAsync(worker.Environment, generation, ct);
        if (body.TooLarge)
        {
            await SyncResponses.WriteErrorAsync(context, SyncErrorCodes.InternalError);
            return;
        }

        response.StatusCode = StatusCodes.Status200OK;
        response.ContentType = SyncResponses.JsonMediaType;
        response.ContentLength = body.Gzip.Length;
        response.Headers.ContentEncoding = SyncEndpoints.GzipEncoding;
        response.Headers.ETag = SyncEndpoints.EntityTag(body.Generation);
        response.Headers.CacheControl = SyncResponses.NoStore;
        await response.Body.WriteAsync(body.Gzip, ct);
    }

    /// <summary>
    /// <c>schema</c>: parametre yoksa 1; varsa tam olarak bir değer, ondalık, işaretsiz, baştaki sıfırsız ve
    /// 1..<see cref="int.MaxValue"/> (<see cref="NumberStyles.None"/>, <see cref="CultureInfo.InvariantCulture"/>).
    /// Boşluk, ayırıcı ve boş değer kabul edilmez.
    /// </summary>
    internal static bool TryParseSchema(StringValues values, out int schema)
    {
        schema = 1;
        if (values.Count == 0)
        {
            return true;
        }

        return values.Count == 1
            && values[0] is { Length: > 0 } value
            && value[0] != '0'
            && int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out schema);
    }
}
