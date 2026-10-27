namespace AiConvertor.Api.Contracts.Environments;

// Ortamın kendisi (EnvironmentDefinition) snapshot biçimli bir gövdedir ve DTO değildir: Core'un katı parça
// okuyucusuyla işlenir (docs/snapshot-bicimi.md "Parçalar").

/// <summary><c>GET /v1/environments</c> listesindeki bir ortam.</summary>
public sealed record EnvironmentSummary
{
    public required string Name { get; init; }

    /// <summary>Snapshot'taki dize değeri (ör. <c>test</c>).</summary>
    public required string Type { get; init; }

    /// <summary>Snapshot'taki dize değeri (ör. <c>http_ws</c>).</summary>
    public required string ProtocolFamily { get; init; }

    /// <summary>Etkin revizyon; dağıtım yoksa 0.</summary>
    public required long Revision { get; init; }

    /// <summary>Ortam tanımının güçlü ETag'i (tırnaklı, opak).</summary>
    public required string Etag { get; init; }

    /// <summary>
    /// Ortamın erişim adresi (FR-12.1): <c>ControlPlane:AccessUrlTemplate</c>'ten üretilir, sonunda <c>/</c> yoktur. Şablon
    /// yoksa null ve yazılmaz.
    /// </summary>
    public string? AccessUrl { get; init; }
}
