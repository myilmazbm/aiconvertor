namespace AiConvertor.Api.Contracts.Problems;

/// <summary>
/// <c>/v1</c> hata gövdesi (RFC 9457, <c>application/problem+json</c>; FR-20.8). Biçim docs/yonetim-api.md
/// "Hata gövdesi"ndedir.
/// </summary>
public sealed record ProblemBody
{
    /// <summary><c>urn:aiconvertor:error:&lt;kod&gt;</c>.</summary>
    public required string Type { get; init; }

    /// <summary>Katalogdaki sabit İngilizce mesaj.</summary>
    public required string Title { get; init; }

    /// <summary>HTTP durumu; yanıtın durumuyla aynıdır.</summary>
    public required int Status { get; init; }

    /// <summary>Katalogdaki kod (ERR-6xx–8xx).</summary>
    public required string Code { get; init; }

    public string? Detail { get; init; }

    /// <summary>Sorgusuz istek yolu.</summary>
    public required string Instance { get; init; }

    /// <summary>İsteğin korelasyon kimliği; <c>X-Correlation-ID</c> yanıt başlığıyla aynıdır.</summary>
    public required string CorrelationId { get; init; }

    /// <summary>Alan hataları; yoksa null ve yazılmaz.</summary>
    public IReadOnlyList<ProblemError>? Errors { get; init; }
}

/// <summary>Problem gövdesindeki bir alan hatası.</summary>
public sealed record ProblemError
{
    /// <summary>Hatanın yeri: <c>$…</c>, <c>route.&lt;ad&gt;</c>, <c>query.&lt;ad&gt;</c> ya da <c>#/…</c>.</summary>
    public required string Path { get; init; }

    /// <summary><c>ConfigErrorCodes</c> ya da <c>ManagementErrorCodes</c> değeri; ERR kodu değildir.</summary>
    public required string Code { get; init; }

    /// <summary>Sabit İngilizce mesaj; girdideki değeri içermez.</summary>
    public required string Message { get; init; }

    /// <summary>Hata bir proxy'ye aitse (dağıtım doğrulaması) o proxy'nin kimliği.</summary>
    public string? ProxyId { get; init; }

    /// <summary>
    /// Hata bir politika tanımına aitse (dağıtım doğrulaması; yol <c>$.policies[k]</c>, <c>$.proxies[i].policies[j]</c>
    /// ya da <c>$.proxies[i].endpoints[e].policies[j]</c> ile başlar) o tanımın kimliği.
    /// </summary>
    public string? PolicyId { get; init; }
}
