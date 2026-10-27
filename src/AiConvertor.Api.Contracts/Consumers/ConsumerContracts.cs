using System.Text;

namespace AiConvertor.Api.Contracts.Consumers;

// Tüketici kurulum geneldir; kimlik bilgisi tüketiciye ve bir ortama bağlıdır (spec §6.2). Kimlik bilgisi türü
// IdentitySetRules.CredentialTypes'tan bir dizedir. Secret yalnız oluşturma yanıtında bir kez gösterilir; kontrol düzlemi
// yalnız özetini saklar (FR-10.5).

/// <summary><c>POST /v1/consumers</c> gövdesi.</summary>
public sealed record ConsumerCreateRequest
{
    /// <summary>Tüketici kimliği; oluşturulduktan sonra değişmez (FR-10.4).</summary>
    public required string Id { get; init; }
}

/// <summary><c>GET /v1/consumers</c> listesindeki bir tüketici.</summary>
public sealed record ConsumerSummary
{
    public required string Id { get; init; }

    public required DateTimeOffset CreatedAt { get; init; }
}

/// <summary>Bir tüketici ve bütün ortamlardaki kimlik bilgileri.</summary>
public sealed record ConsumerResource
{
    public required string Id { get; init; }

    public required DateTimeOffset CreatedAt { get; init; }

    /// <summary>Kimlik bilgileri; önce <c>environment</c>'a, sonra <c>id</c>'ye göre ordinal sıralı.</summary>
    public required IReadOnlyList<CredentialSummary> Credentials { get; init; }
}

/// <summary>Bir kimlik bilgisinin özeti; secret ve secret özeti içermez.</summary>
public sealed record CredentialSummary
{
    public required string Id { get; init; }

    public required string Environment { get; init; }

    /// <summary>Kimlik bilgisi türü (<c>api_key</c>, <c>basic</c> ya da <c>client</c>).</summary>
    public required string Type { get; init; }

    public required DateTimeOffset CreatedAt { get; init; }

    /// <summary>OAuth2 istemci kimliği; yalnız <c>client</c> türünde dolu.</summary>
    public string? ClientId { get; init; }

    /// <summary>Erişim token'ı ömrü (saniye); yalnız <c>client</c> türünde dolu.</summary>
    public int? TokenTtlSeconds { get; init; }
}

/// <summary><c>POST /v1/environments/{environment}/consumers/{id}/credentials</c> gövdesi.</summary>
public sealed record CredentialCreateRequest
{
    /// <summary>Kimlik bilgisi türü (<c>api_key</c>, <c>basic</c> ya da <c>client</c>).</summary>
    public required string Type { get; init; }

    /// <summary>Erişim token'ı ömrü (saniye); yalnız <c>client</c> türünde verilebilir, null ise varsayılan.</summary>
    public int? TokenTtlSeconds { get; init; }
}

/// <summary>Oluşturulan kimlik bilgisi; <see cref="Secret"/> yalnız bu yanıtta bir kez gösterilir.</summary>
public sealed record CredentialCreatedResponse
{
    public required string Id { get; init; }

    /// <summary>Kimlik bilgisinin tüketicisi.</summary>
    public required string Consumer { get; init; }

    public required string Environment { get; init; }

    /// <summary>Kimlik bilgisi türü (<c>api_key</c>, <c>basic</c> ya da <c>client</c>).</summary>
    public required string Type { get; init; }

    public required DateTimeOffset CreatedAt { get; init; }

    /// <summary>API anahtarı, Basic parolası ya da istemci secret'ı.</summary>
    public required string Secret { get; init; }

    /// <summary>Basic kullanıcı adı; yalnız <c>basic</c> türünde dolu.</summary>
    public string? Username { get; init; }

    /// <summary>OAuth2 istemci kimliği; yalnız <c>client</c> türünde dolu.</summary>
    public string? ClientId { get; init; }

    /// <summary>Erişim token'ı ömrü (saniye); yalnız <c>client</c> türünde dolu.</summary>
    public int? TokenTtlSeconds { get; init; }

    // Secret bir log satırı ya da istisna mesajı kaydı biçimlendirse de sızmaz.
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Id = ").Append(Id).Append(", Consumer = ").Append(Consumer)
            .Append(", Environment = ").Append(Environment).Append(", Type = ").Append(Type);
        return true;
    }
}
