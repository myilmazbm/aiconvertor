namespace AiConvertor.Api.Contracts.Deployments;

/// <summary><c>POST /v1/environments/{environment}/deployments</c> gövdesi.</summary>
/// <remarks>
/// Alanlar arası kurallar uçtadır (422): <see cref="ExpectedRevision"/> <see cref="DryRun"/> false iken zorunludur,
/// <see cref="ProxyVersion"/> yalnız deploy'da, <see cref="TargetRevision"/> yalnız rollback'te geçerlidir.
/// </remarks>
public sealed record DeploymentRequest
{
    /// <summary><c>DeploymentActions</c> değerlerinden biri.</summary>
    public required string Action { get; init; }

    public string? ProxyId { get; init; }

    /// <summary>Gözden geçirilen taslak sürümü; güncel sürümden farklıysa dağıtım uygulanmaz.</summary>
    public long? ProxyVersion { get; init; }

    public long? TargetRevision { get; init; }

    /// <summary>İyimser kilit (FR-12.5): ortamın beklenen etkin revizyonu.</summary>
    public long? ExpectedRevision { get; init; }

    public string? Description { get; init; }

    public bool Keep { get; init; }

    public bool DryRun { get; init; }
}

/// <summary>Bir dağıtım işleminin sonucu.</summary>
public sealed record DeploymentResult
{
    public required string Environment { get; init; }

    public required string Action { get; init; }

    /// <summary>Oluşan revizyon; <see cref="DryRun"/> true iken null.</summary>
    public long? Revision { get; init; }

    public required bool DryRun { get; init; }

    /// <summary>Yeni snapshot'taki proxy kimlikleri, snapshot sırasıyla.</summary>
    public required IReadOnlyList<string> Proxies { get; init; }

    /// <summary>
    /// Dağıtımı engellemeyen uyarılar (K-040 (i)): kod başına en çok 100 öğe, kod içinde snapshot sırasıyla. Uyarı yoksa
    /// null ve yazılmaz.
    /// </summary>
    public IReadOnlyList<DeploymentWarning>? Warnings { get; init; }

    /// <summary>Uyarıların kesilmemiş toplamı (≥ 1); uyarı yoksa null ve yazılmaz.</summary>
    public int? WarningCount { get; init; }
}

/// <summary>
/// Dağıtımın bir uyarısı. Rota yolu, host, başlık ve değişken değeri taşımaz: çözülmüş değer bir secret olabilir (MR-11).
/// </summary>
public sealed record DeploymentWarning
{
    /// <summary><see cref="DeploymentWarningCodes"/> değerlerinden biri.</summary>
    public required string Code { get; init; }

    /// <summary>Uyarının yeni snapshot'taki JSON yolu (ör. <c>$.proxies[1].endpoints[0]</c>).</summary>
    public required string Path { get; init; }

    /// <summary>Koda bağlı sabit İngilizce metin.</summary>
    public required string Message { get; init; }

    public required string ProxyId { get; init; }

    /// <summary>İstekleri alan proxy; yalnız <see cref="DeploymentWarningCodes.RouteConflict"/>'te yazılır.</summary>
    public string? WinnerProxyId { get; init; }

    /// <summary>İstekleri alan endpoint'in JSON yolu; yalnız <see cref="DeploymentWarningCodes.RouteConflict"/>'te yazılır.</summary>
    public string? WinnerPath { get; init; }
}

/// <summary>Uyarı kodları (<see cref="DeploymentWarning.Code"/>); istemci bilinmeyen kodu da kabul eder.</summary>
public static class DeploymentWarningCodes
{
    /// <summary>Endpoint, önce gelen bir proxy'nin endpoint'iyle aynı ölçütleri taşır (K-040 (h)).</summary>
    public const string RouteConflict = "route_conflict";
}

/// <summary><c>GET /v1/environments/{environment}/route-conflicts</c> yanıtı: etkin revizyonun rota çakışmaları.</summary>
public sealed record RouteConflictReport
{
    public required string Environment { get; init; }

    /// <summary>Etkin revizyon; dağıtım yoksa 0.</summary>
    public required long Revision { get; init; }

    /// <summary>Kaybeden endpoint sayısı; <see cref="Items"/>'ın sınırından etkilenmez.</summary>
    public required int Total { get; init; }

    /// <summary>İlk çakışmalar, snapshot sırasıyla; en çok 100 öğe.</summary>
    public required IReadOnlyList<RouteConflict> Items { get; init; }
}

/// <summary>Kaybeden endpoint ve onun isteklerini alan endpoint.</summary>
public sealed record RouteConflict
{
    public required string ProxyId { get; init; }

    /// <summary>Kaybeden endpoint'in etkin snapshot'taki JSON yolu.</summary>
    public required string Path { get; init; }

    public required string WinnerProxyId { get; init; }

    public required string WinnerPath { get; init; }
}

/// <summary>Bir ortamın etkin dağıtımı.</summary>
public sealed record EnvironmentDeployment
{
    public required string Environment { get; init; }

    /// <summary>Etkin revizyon; dağıtım yoksa 0.</summary>
    public required long Revision { get; init; }

    /// <summary>Etkin revizyondaki proxy'ler, snapshot sırasıyla.</summary>
    public required IReadOnlyList<DeployedProxy> Proxies { get; init; }

    /// <summary>Ortamın erişim adresi (FR-12.1); şablon yoksa null ve yazılmaz.</summary>
    public string? AccessUrl { get; init; }
}

/// <summary>Etkin revizyondaki bir proxy.</summary>
public sealed record DeployedProxy
{
    public required string Id { get; init; }

    public required string Name { get; init; }

    /// <summary>Birincil taban yolu; <c>client_route.paths</c>, host ve başlık ölçütleri burada görünmez.</summary>
    public required string BasePath { get; init; }

    public required long ProxyVersion { get; init; }

    public required DateTimeOffset DeployedAt { get; init; }

    public required string DeployedBy { get; init; }

    /// <summary>
    /// Proxy'nin adresi: ortamın erişim adresi ve <see cref="BasePath"/> (taban yolu <c>/</c> ise sonda <c>/</c>). Şablon
    /// yoksa null ve yazılmaz.
    /// </summary>
    public string? Url { get; init; }
}

/// <summary>Revizyon geçmişindeki bir kayıt.</summary>
public sealed record RevisionSummary
{
    public required long Revision { get; init; }

    public required string Action { get; init; }

    public string? ProxyId { get; init; }

    /// <summary>Rollback'te hedef alınan revizyon.</summary>
    public long? SourceRevision { get; init; }

    public string? Description { get; init; }

    public required bool Keep { get; init; }

    public required DateTimeOffset CreatedAt { get; init; }

    public required string Actor { get; init; }
}

/// <summary><c>PUT /v1/environments/{environment}/revisions/{revision}/keep</c> gövdesi.</summary>
public sealed record RevisionKeepRequest
{
    /// <summary>"Asla silme" işareti (FR-12.4); zorunludur. İşaretli revizyon silinmez ve budanmaz.</summary>
    public required bool Keep { get; init; }
}
