namespace AiConvertor.Api.Contracts.Environments;

// Ortamın izleme oturumu (FR-11.5 çekirdeği, K-036 (e)): ortam başına tek oturum, 5 dk, isteğe bağlı proxy süzgeci.
// Oturum Worker'lara olay akışıyla bildirilir; izler trafik loguyla taşınır.

/// <summary><c>GET</c> ve <c>PUT /v1/environments/{environment}/tracing</c> yanıtı.</summary>
public sealed record TracingStatus
{
    public required string Environment { get; init; }

    /// <summary>Oturum kontrol düzleminin saatiyle şu an açıksa (<c>until</c> &gt; şimdi) true.</summary>
    public required bool Active { get; init; }

    /// <summary>Son oturumun proxy süzgeci; süzgeç yoksa ya da oturum durdurulduysa yazılmaz.</summary>
    public string? ProxyId { get; init; }

    /// <summary>Son oturumun başlangıcı; oturum durdurulduysa ya da hiç başlamadıysa yazılmaz.</summary>
    public DateTimeOffset? StartedAt { get; init; }

    /// <summary>Son oturumun bitişi (başlangıç + 300 sn); oturum durdurulduysa ya da hiç başlamadıysa yazılmaz.</summary>
    public DateTimeOffset? Until { get; init; }

    /// <summary>Son oturumu başlatan aktör (ör. <c>user:admin</c>); oturum durdurulduysa yazılmaz.</summary>
    public string? StartedBy { get; init; }
}

/// <summary><c>PUT /v1/environments/{environment}/tracing</c> gövdesi.</summary>
public sealed record TracingRequest
{
    /// <summary>Yalnız bu proxy'nin istekleri izlenir; yoksa ya da null ise bütün proxy'ler izlenir.</summary>
    public string? ProxyId { get; init; }
}
