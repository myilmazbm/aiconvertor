using System.Text;
using AiConvertor.ControlPlane.Security;
using AiConvertor.Core.Sync;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.ControlPlane.Sync;

/// <summary>
/// <c>GET /internal/sync/v1/ca</c>: iç CA sertifikası (PEM). Sertifikasız bağlantıda da çalışır; Worker gövdeyi kayıt
/// token'ındaki pin'le doğrular (docs/senkron-protokolu.md "CA sertifikasının çekilmesi").
/// </summary>
internal static class CaEndpoint
{
    /// <summary>Ucu verilen CA ile kurar.</summary>
    public static InternalEndpoint Create(InternalCa ca)
    {
        ArgumentNullException.ThrowIfNull(ca);

        // CA başlatmada yüklenir; uç kurulurken henüz yüklenmemiş olabilir. PEM ASCII'dir.
        return new InternalEndpoint(HttpMethods.Get, SyncProtocol.CaPath, RequiresWorker: false, request =>
            SyncResponses.WriteAsync(request.Http, StatusCodes.Status200OK, SyncProtocol.PemMediaType,
                Encoding.ASCII.GetBytes(ca.CertificatePem)));
    }
}
