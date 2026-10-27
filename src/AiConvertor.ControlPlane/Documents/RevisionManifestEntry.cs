using System.Text.Json;

namespace AiConvertor.ControlPlane.Documents;

/// <summary>
/// Revizyon manifestinin bir öğesi: revizyondaki bir proxy'nin kimliği ve dağıtılan taslak sürümü. Manifest, revizyon
/// kaydının <c>manifest</c> kolonunda snapshot sırasıyla <c>[{"id":"…","proxy_version":n}]</c> olarak saklanır; içerik
/// açılmadan okunur ve secret içermez.
/// </summary>
internal sealed record RevisionManifestEntry
{
    public required string Id { get; init; }

    public required long ProxyVersion { get; init; }

    public static string Write(IReadOnlyList<RevisionManifestEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        return JsonSerializer.Serialize(entries, ControlPlaneJsonContext.Default.IReadOnlyListRevisionManifestEntry);
    }

    /// <summary>Manifesti katı okur; JSON bozuksa ya da null öğe varsa fırlatır (fail-closed, istekte 500).</summary>
    public static IReadOnlyList<RevisionManifestEntry> Read(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        var entries = JsonSerializer.Deserialize(json, ControlPlaneJsonContext.Default.IReadOnlyListRevisionManifestEntry)
            ?? throw new JsonException("The revision manifest is null.");

        // RespectNullableAnnotations liste öğelerine uygulanmaz; null öğe burada reddedilir.
        foreach (var entry in entries)
        {
            if (entry is null)
            {
                throw new JsonException("The revision manifest has a null entry.");
            }
        }

        return entries;
    }
}
