using System.Text.Json;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Common;
using AiConvertor.Api.Contracts.Consumers;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.ControlPlane.Access;
using AiConvertor.ControlPlane.Configuration;
using AiConvertor.ControlPlane.Http;
using AiConvertor.ControlPlane.Sync;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace AiConvertor.ControlPlane.Consumers;

/// <summary>
/// İmza anahtarı uçları (docs/yonetim-api.md "İmza anahtarları"): liste (<c>viewer</c>) ve döndürme (<c>admin</c>).
/// Döndürme isteğinin gövdesi okunmaz. Başarılı döndürmenin commit'inden sonra ortamın değişim sinyali verilir
/// (<see cref="RevisionFeed"/>); geri alınan döndürme sinyal vermez.
/// </summary>
internal sealed class SigningKeyEndpoints(IConfigStore store, SigningKeys keys, RevisionFeed feed)
{
    private const string EnvironmentKey = "environment";

    public static void Map(RouteGroupBuilder v1)
    {
        ArgumentNullException.ThrowIfNull(v1);
        v1.MapGet("/environments/{environment}/signing-keys", context => Resolve(context).ListAsync(context));
        v1.MapPost("/environments/{environment}/signing-keys", context => Resolve(context).RotateAsync(context))
            .RequireAdmin();
    }

    internal async Task ListAsync(HttpContext context)
    {
        var environment = RouteEnvironment(context);
        var ct = context.RequestAborted;
        IReadOnlyList<SigningKeyResource> items;
        await using (var read = await store.BeginAsync(StoreAccess.Read, ct))
        {
            items = await keys.ListAsync(read, environment, ct);
        }

        await ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, null, JsonSerializer.SerializeToUtf8Bytes(
            new ResourceList<SigningKeyResource> { Items = items },
            ManagementJsonContext.Default.ResourceListSigningKeyResource));
    }

    /// <summary>
    /// Anahtarı tek yazma işleminde döndürür; 201 yeni etkin anahtardır. Anahtarın adreslenebilir bir kaynağı olmadığı
    /// için yanıt <c>Location</c> taşımaz.
    /// </summary>
    internal async Task RotateAsync(HttpContext context)
    {
        var environment = RouteEnvironment(context);
        var ct = context.RequestAborted;
        SigningKeyResource created;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            created = await keys.RotateAsync(transaction, environment, context, ct);
            await transaction.CommitAsync(ct);
        }

        feed.Signal(environment);
        await ResourceResponses.WriteAsync(context, StatusCodes.Status201Created, null,
            JsonSerializer.SerializeToUtf8Bytes(created, ManagementJsonContext.Default.SigningKeyResource));
    }

    // Yol parametresi ad kuralına göre denetlenmez; ortam yoksa 404 döner. Boş değer hiçbir ortamın adı değildir.
    private static string RouteEnvironment(HttpContext context) =>
        context.Request.RouteValues[EnvironmentKey] is string { Length: > 0 } value
            ? value
            : throw new ManagementProblemException(ManagementErrors.NotFound);

    private static SigningKeyEndpoints Resolve(HttpContext context) =>
        context.RequestServices.GetRequiredService<SigningKeyEndpoints>();
}
