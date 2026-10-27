using System.Text;

namespace AiConvertor.Api.Contracts.Auth;

// Parola ve token taşıyan kayıtlarda ToString (PrintMembers) bu alanları yazmaz: bir log satırı ya da istisna mesajı
// kaydı biçimlendirse de secret sızmaz.

/// <summary><c>POST /v1/auth/login</c> gövdesi.</summary>
public sealed record LoginRequest
{
    public required string Username { get; init; }

    public required string Password { get; init; }

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Username = ").Append(Username);
        return true;
    }
}

/// <summary>Başarılı girişin yanıtı: oturum token'ı.</summary>
public sealed record TokenResponse
{
    /// <summary>Opak Bearer token'ı; yalnız bu yanıtta bir kez gösterilir.</summary>
    public required string Token { get; init; }

    public required string TokenId { get; init; }

    public required string Role { get; init; }

    public required DateTimeOffset ExpiresAt { get; init; }

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("TokenId = ").Append(TokenId).Append(", Role = ").Append(Role);
        return true;
    }
}

/// <summary><c>POST /v1/auth/password</c> gövdesi.</summary>
public sealed record PasswordChangeRequest
{
    public required string CurrentPassword { get; init; }

    public required string NewPassword { get; init; }

    private bool PrintMembers(StringBuilder builder) => false;
}

/// <summary><c>POST /v1/tokens</c> gövdesi.</summary>
public sealed record ApiTokenCreateRequest
{
    public required string Name { get; init; }

    /// <summary><c>ManagementRoles</c> değerlerinden biri.</summary>
    public required string Role { get; init; }

    /// <summary>Geçerlilik süresi (gün); null ise sunucunun varsayılanı.</summary>
    public int? ExpiresInDays { get; init; }
}

/// <summary>Oluşturulan API token'ı; <see cref="Token"/> yalnız bu yanıtta bir kez gösterilir.</summary>
public sealed record ApiTokenCreated
{
    public required string Id { get; init; }

    public required string Name { get; init; }

    public required string Role { get; init; }

    public required DateTimeOffset CreatedAt { get; init; }

    public required DateTimeOffset ExpiresAt { get; init; }

    public required string Token { get; init; }

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Id = ").Append(Id).Append(", Name = ").Append(Name).Append(", Role = ").Append(Role);
        return true;
    }
}

/// <summary>Listelenen bir token; token, secret ve hash içermez.</summary>
public sealed record ApiTokenResource
{
    public required string Id { get; init; }

    public required string Name { get; init; }

    public required string Role { get; init; }

    /// <summary><c>TokenKinds</c> değerlerinden biri.</summary>
    public required string Kind { get; init; }

    /// <summary>Oturum token'ının kullanıcısı; API token'ında null.</summary>
    public string? User { get; init; }

    public required DateTimeOffset CreatedAt { get; init; }

    public required DateTimeOffset ExpiresAt { get; init; }

    /// <summary>Token'ı oluşturan aktör (ör. <c>user:admin</c>).</summary>
    public required string CreatedBy { get; init; }
}
