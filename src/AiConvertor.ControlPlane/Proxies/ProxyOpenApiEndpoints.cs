using AiConvertor.Api.Contracts.Errors;
using AiConvertor.ControlPlane.Configuration;
using AiConvertor.ControlPlane.Deployment;
using AiConvertor.ControlPlane.Hosting;
using AiConvertor.ControlPlane.Http;
using AiConvertor.Core.Configuration;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace AiConvertor.ControlPlane.Proxies;

/// <summary>
/// Dağıtılmış proxy'nin OpenAPI belgesi (docs/yonetim-api.md "OpenAPI üretimi"; FR-1.5, K-040 (k)). Kaynak ortamın etkin
/// revizyonudur, taslak değildir. Belgeyi <see cref="OpenApiExporter"/> üretir. Okumadır: <c>viewer</c> yeterlidir, audit
/// yazılmaz ve ETag yoktur (K-040 (l)). Belleği istek sayısı büyütmez (T-M10-DZ-05): belgeler tek tek üretilir
/// (<see cref="ActiveRevisionGate"/>), aynı belgenin süren yanıtları tek diziyi paylaşır ve gövde dilimlerle yazılır.
/// </summary>
internal sealed class ProxyOpenApiEndpoints(
    IConfigStore store,
    EnvironmentRevisions revisions,
    RevisionCodec codec,
    ControlPlaneOptions options,
    ActiveRevisionGate gate)
{
    private const string EnvironmentKey = "environment";
    private const string IdKey = "id";

    // Yalnız yuva sahibi dokunur; ayrı kilit yoktur. Diziyi yalnız süren yanıtlar tutar: bu bir hız önbelleği değildir.
    // Anahtar yeter: revizyon numarası ortam yeniden kurulunca da ilerler (K-021) ve erişim adresi süreç boyunca sabittir.
    private readonly Dictionary<(string Environment, string Id), (long Revision, WeakReference<byte[]> Body)> _documents = [];

    /// <summary>Paylaşılan belgelerin kayıtları. Yalnız testler; istek sürerken okunmaz.</summary>
    internal IReadOnlyDictionary<(string Environment, string Id), (long Revision, WeakReference<byte[]> Body)> Documents =>
        _documents;

    public static void Map(RouteGroupBuilder v1)
    {
        ArgumentNullException.ThrowIfNull(v1);
        v1.MapGet("/environments/{environment}/proxies/{id}/openapi",
            context => context.RequestServices.GetRequiredService<ProxyOpenApiEndpoints>().GetOpenApiAsync(context));
    }

    /// <summary>
    /// Ortam yoksa, etkin revizyonu yoksa ya da proxy etkin revizyonda değilse 404 ERR-603. İçeriği okunamayan revizyon
    /// istisnadır (500 ERR-600).
    /// </summary>
    internal async Task GetOpenApiAsync(HttpContext context)
    {
        var environment = RouteValue(context, EnvironmentKey);
        var id = RouteValue(context, IdKey);
        var ct = context.RequestAborted;
        byte[] body;
        await gate.EnterAsync(ct);
        try
        {
            body = await ReadDocumentAsync(environment, id, ct);
        }
        finally
        {
            // Yanıt yazımı yuvanın dışındadır: yavaş istemci yuvayı tutamaz.
            gate.Release();
        }

        await ResourceResponses.WriteSlicedAsync(context, StatusCodes.Status200OK, body);
    }

    // Belgenin baytları; yuva sahibi çağırır. Ayrı metottur: revizyon kaydı ve snapshot bu metodun yerelidir ve yanıt
    // yazılırken bellekte tutulmaz.
    private async Task<byte[]> ReadDocumentAsync(string environment, string id, CancellationToken ct)
    {
        RevisionRecord record;
        await using (var transaction = await store.BeginAsync(StoreAccess.Read, ct))
        {
            await DeploymentService.EnsureEnvironmentAsync(transaction, environment, ct);
            var active = await revisions.GetActiveAsync(transaction, environment, ct);
            if (active == 0)
            {
                throw new ManagementProblemException(ManagementErrors.NotFound);
            }

            if (_documents.TryGetValue((environment, id), out var shared) && shared.Revision == active
                && shared.Body.TryGetTarget(out var live))
            {
                return live;
            }

            record = await transaction.GetRevisionRecordAsync(environment, active, ct)
                ?? throw new InvalidOperationException("The active revision record does not exist.");
        }

        // Çözme ve üretim CPU işidir; okuma işlemi bu sırada açık tutulmaz.
        var snapshot = codec.Decode(environment, record.Revision, record.Content);
        var proxy = snapshot.Proxies.FirstOrDefault(p => string.Equals(p.Id, id, StringComparison.Ordinal))
            ?? throw new ManagementProblemException(ManagementErrors.NotFound);
        var body = OpenApiExporter.Export(proxy, record.Revision, options.AccessUrl(environment));
        Share((environment, id), record.Revision, body);
        return body;
    }

    // Dizisi ölmüş kayıtlar yeni kayıt yazılırken silinir. Buraya yalnız bulunan proxy ulaşır; istek yolu sözlüğü büyütemez.
    private void Share((string Environment, string Id) key, long revision, byte[] body)
    {
        foreach (var (other, document) in _documents)
        {
            if (!document.Body.TryGetTarget(out _))
            {
                _documents.Remove(other);
            }
        }

        _documents[key] = (revision, new WeakReference<byte[]>(body));
    }

    // Yol parametreleri ad kuralına göre denetlenmez; kaynak yoksa 404 döner. Boş değer hiçbir kaynağın adı değildir.
    private static string RouteValue(HttpContext context, string key) =>
        context.Request.RouteValues[key] is string { Length: > 0 } value
            ? value
            : throw new ManagementProblemException(ManagementErrors.NotFound);
}
