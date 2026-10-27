using System.Text.Json;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.ControlPlane.Configuration;
using AiConvertor.ControlPlane.Deployment;
using AiConvertor.ControlPlane.Http;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace AiConvertor.ControlPlane.Certificates;

/// <summary>
/// <c>GET /v1/environments/{environment}/certificates</c> (<c>viewer</c>; docs/yonetim-api.md "Ortam sertifikaları"):
/// ortamın etkin revizyonundaki keystore ve truststore sertifikaları, süre aşamalarıyla (FR-17.4, K-031 (g)). Okuma
/// olduğu için audit yazılmaz; ETag yoktur. Yanıt PEM ve özel anahtar taşımaz.
/// </summary>
internal sealed class EnvironmentCertificateEndpoints(
    IConfigStore store, EnvironmentCertificates certificates, TimeProvider time)
{
    private const string EnvironmentKey = "environment";

    public static void Map(RouteGroupBuilder v1)
    {
        ArgumentNullException.ThrowIfNull(v1);
        v1.MapGet("/environments/{environment}/certificates", context => Resolve(context).ListAsync(context));
    }

    /// <summary>
    /// Sıra: ortam yoksa 404 ERR-603; etkin revizyon ve envanteri aynı okuma işleminde okunur (revizyon yoksa
    /// <c>revision</c> yazılmaz ve liste boştur); çözülemeyen içerik 500 ERR-600.
    /// </summary>
    internal async Task ListAsync(HttpContext context)
    {
        var environment = context.Request.RouteValues[EnvironmentKey] is string { Length: > 0 } name
            ? name
            : throw new ManagementProblemException(ManagementErrors.NotFound);
        var ct = context.RequestAborted;
        ActiveCertificates active;
        await using (var read = await store.BeginAsync(StoreAccess.Read, ct))
        {
            await DeploymentService.EnsureEnvironmentAsync(read, environment, ct);
            active = await certificates.ReadAsync(read, environment, ct);
        }

        var body = EnvironmentCertificates.ToList(environment, active, time.GetUtcNow());
        await ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, null,
            JsonSerializer.SerializeToUtf8Bytes(body, ManagementJsonContext.Default.EnvironmentCertificateList));
    }

    private static EnvironmentCertificateEndpoints Resolve(HttpContext context) =>
        context.RequestServices.GetRequiredService<EnvironmentCertificateEndpoints>();
}
