using System.Text.Json;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Documents;

/// <summary>
/// Ortam enkarnasyonu belgesi (kind <c>environment_meta</c>, ortam <c>""</c>, id ortam adı; K-021). Ortam belgesiyle aynı
/// işlemde yazılır ve silinir. Revizyon sayacı ortam silinse de korunduğu için yeniden oluşturulan ortam yalnız
/// <see cref="FirstRevision"/> ve sonrasındaki revizyonları görür.
/// </summary>
internal sealed record EnvironmentMetaDocument
{
    /// <summary>Bu enkarnasyonun ilk revizyon numarası: oluşturma anındaki sayaç + 1.</summary>
    public required long FirstRevision { get; init; }

    public string ToJson() => JsonSerializer.Serialize(this, ControlPlaneJsonContext.Default.EnvironmentMetaDocument);

    /// <summary>Belgeyi katı okur; sürüm farklıysa ya da JSON bozuksa fırlatır (fail-closed, istekte 500).</summary>
    public static EnvironmentMetaDocument Read(StoredDocument document, ILogger logger)
    {
        DocumentKinds.EnsureSchemaVersion(document, DocumentKinds.CurrentVersion, logger);
        return JsonSerializer.Deserialize(document.Json, ControlPlaneJsonContext.Default.EnvironmentMetaDocument)
            ?? throw new JsonException("The environment meta document is null.");
    }
}
