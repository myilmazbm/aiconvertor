using System.Text;

namespace AiConvertor.Api.Contracts.Proxies;

// Proxy key (FR-1.4, K-034) proxy ve ortam başınadır. Secret yalnız üretim ve yenileme yanıtında bir kez gösterilir;
// kontrol düzlemi yalnız özetini saklar. Yeni anahtar revizyona yalnız yeniden dağıtımla girer.

/// <summary><c>GET /v1/environments/{environment}/proxies/{id}/proxy-key</c> yanıtı; secret ve özet içermez.</summary>
public sealed record ProxyKeyResource
{
    /// <summary><c>pk-</c> ve 32 küçük harf hex.</summary>
    public required string ClientId { get; init; }

    /// <summary>Anahtarın ilk üretildiği zaman; yenileme değiştirmez.</summary>
    public required DateTimeOffset CreatedAt { get; init; }

    /// <summary>Son yenileme zamanı; anahtar hiç yenilenmediyse yazılmaz.</summary>
    public DateTimeOffset? RotatedAt { get; init; }
}

/// <summary>
/// Üretilen ya da yenilenen anahtar; <see cref="ClientSecret"/> yalnız bu yanıtta bir kez gösterilir.
/// <see cref="object.ToString"/> secret'ı yazmaz.
/// </summary>
public sealed record ProxyKeyCreated
{
    /// <summary><c>pk-</c> ve 32 küçük harf hex; yenileme yeni bir değer üretir.</summary>
    public required string ClientId { get; init; }

    /// <summary>43 karakterlik dolgusuz base64url secret.</summary>
    public required string ClientSecret { get; init; }

    /// <summary>Anahtarın ilk üretildiği zaman; yenileme değiştirmez.</summary>
    public required DateTimeOffset CreatedAt { get; init; }

    /// <summary>Yenileme zamanı; yalnız yenileme yanıtında yazılır.</summary>
    public DateTimeOffset? RotatedAt { get; init; }

    // Secret bir log satırı ya da istisna mesajı kaydı biçimlendirse de sızmaz.
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("ClientId = ").Append(ClientId);
        return true;
    }
}

/// <summary><c>POST /v1/environments/{environment}/proxies/{id}/proxy-key/rotate</c> gövdesi.</summary>
public sealed record ProxyKeyRotateRequest
{
    /// <summary>Yenileme yalnız <c>true</c> ile uygulanır; alan yoksa, null ya da <c>false</c> ise istek reddedilir.</summary>
    public bool? Confirm { get; init; }
}
