using System.Text.Json;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Documents;

/// <summary>
/// Bir proxy'nin bir ortamdaki dağıtım kaydı (kind <c>deployment</c>, ortam ortam adı, id proxy kimliği; sürüm
/// <see cref="DocumentKinds.CurrentVersion"/>). Proxy ortamın etkin revizyonunda varsa o ortamda kaydı vardır; kaydı
/// dağıtım işlemi eşitler. Kaydı olan proxy taslağı ve ortam silinemez. Proxy listesindeki <c>deployments</c> bu
/// kayıtlardan üretilir.
/// </summary>
internal sealed record DeploymentDocument
{
    /// <summary>Proxy'yi içeren etkin revizyon.</summary>
    public required long Revision { get; init; }

    /// <summary>Dağıtılan taslak sürümü.</summary>
    public required long ProxyVersion { get; init; }

    /// <summary>Snapshot'taki proxy türü dizesi (ör. <c>rest</c>).</summary>
    public required string Type { get; init; }

    public required string Name { get; init; }

    public required string BasePath { get; init; }

    public required DateTimeOffset DeployedAt { get; init; }

    /// <summary>Dağıtımı yapanın audit kimliği (ör. <c>user:admin</c>).</summary>
    public required string DeployedBy { get; init; }

    public string ToJson() => JsonSerializer.Serialize(this, ControlPlaneJsonContext.Default.DeploymentDocument);

    /// <summary>Belgeyi katı okur; sürüm farklıysa ya da JSON bozuksa fırlatır (fail-closed, istekte 500).</summary>
    public static DeploymentDocument Read(StoredDocument document, ILogger logger)
    {
        DocumentKinds.EnsureSchemaVersion(document, DocumentKinds.CurrentVersion, logger);
        return JsonSerializer.Deserialize(document.Json, ControlPlaneJsonContext.Default.DeploymentDocument)
            ?? throw new JsonException("The deployment document is null.");
    }
}
