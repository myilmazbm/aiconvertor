namespace AiConvertor.Api.Contracts.Proxies;

// Proxy taslağının kendisi (ApiProxy) snapshot biçimli bir gövdedir ve DTO değildir: Core'un katı parça okuyucusuyla
// işlenir (docs/snapshot-bicimi.md "Parçalar").

/// <summary><c>GET /v1/proxies</c> listesindeki bir proxy taslağı.</summary>
public sealed record ProxySummary
{
    public required string Id { get; init; }

    public required string Name { get; init; }

    /// <summary>Snapshot'taki dize değeri (ör. <c>rest</c>).</summary>
    public required string Type { get; init; }

    public required string BasePath { get; init; }

    /// <summary>Taslağın güçlü ETag'i (tırnaklı, opak).</summary>
    public required string Etag { get; init; }

    /// <summary>
    /// Taslağın sürümü; her yazımda artar. Dağıtım isteğinin <c>proxy_version</c>'ı bu değerdir (ETag ayrıştırılmaz).
    /// </summary>
    public required long Version { get; init; }

    /// <summary>Taslağın dağıtıldığı ortamlar, ortam adı sırasıyla.</summary>
    public required IReadOnlyList<ProxyDeploymentRef> Deployments { get; init; }
}

/// <summary>Bir proxy'nin bir ortamdaki dağıtımı.</summary>
public sealed record ProxyDeploymentRef
{
    public required string Environment { get; init; }

    /// <summary>Proxy'yi içeren etkin revizyon.</summary>
    public required long Revision { get; init; }

    /// <summary>Dağıtılan taslak sürümü.</summary>
    public required long ProxyVersion { get; init; }
}

/// <summary><c>POST /v1/proxies/import</c> gövdesi.</summary>
public sealed record ProxyImportRequest
{
    public required string ProxyId { get; init; }

    /// <summary>Verilmezse API tanımının başlığı.</summary>
    public string? Name { get; init; }

    /// <summary>Verilmezse sunucu URL'sinin yolu.</summary>
    public string? BasePath { get; init; }

    /// <summary>Hedef URL'leri; her biri <c>primary</c> ve ağırlığı 1 olur. Verilmezse sunucu URL'sinden türetilir.</summary>
    public IReadOnlyList<string>? Targets { get; init; }

    public required ImportSource Source { get; init; }
}

/// <summary>API tanımının kaynağı: <see cref="Url"/> ve <see cref="Content"/>'ten tam biri verilir.</summary>
public sealed record ImportSource
{
    public string? Url { get; init; }

    /// <summary>OpenAPI 3.x ya da Swagger 2.0 belgesi (JSON ya da YAML).</summary>
    public string? Content { get; init; }
}

/// <summary>İçe aktarmanın sonucu.</summary>
public sealed record ProxyImportResult
{
    public required string Id { get; init; }

    /// <summary>Oluşturulan taslağın güçlü ETag'i (tırnaklı, opak).</summary>
    public required string Etag { get; init; }

    /// <summary>API tanımının sürümü: <c>3.0</c>, <c>3.1</c> ya da <c>2.0</c>.</summary>
    public required string SpecificationVersion { get; init; }

    public required int EndpointCount { get; init; }
}
