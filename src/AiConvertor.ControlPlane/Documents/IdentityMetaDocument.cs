using System.Text.Json;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Documents;

/// <summary>
/// Ortamın kimlik nesli belgesi (kind <see cref="DocumentKinds.IdentityMeta"/>, ortam ortam adı, id
/// <see cref="DocumentKinds.IdentityMetaId"/>; sürüm <see cref="DocumentKinds.CurrentVersion"/>). Belge ilk kimlik
/// mutasyonuyla yazılır; yoksa nesil 0'dır. Ortam silinse de korunur (K-021 emsali, K-028 (a)).
/// </summary>
internal sealed record IdentityMetaDocument
{
    /// <summary>Ortamın kimlik nesli, ≥ 1.</summary>
    public required long Generation { get; init; }

    public string ToJson() => JsonSerializer.Serialize(this, ControlPlaneJsonContext.Default.IdentityMetaDocument);

    /// <summary>
    /// Belgeyi katı okur; sürüm farklıysa, JSON bozuksa ya da nesil 1'den küçükse fırlatır (fail-closed, istekte 500).
    /// </summary>
    public static IdentityMetaDocument Read(StoredDocument document, ILogger logger)
    {
        DocumentKinds.EnsureSchemaVersion(document, DocumentKinds.CurrentVersion, logger);
        var content = JsonSerializer.Deserialize(document.Json, ControlPlaneJsonContext.Default.IdentityMetaDocument)
            ?? throw new JsonException("The identity meta document is null.");
        return content.Generation >= 1 ? content : throw new JsonException("The identity meta document is not valid.");
    }
}
