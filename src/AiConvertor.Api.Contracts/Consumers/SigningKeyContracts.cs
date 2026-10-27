namespace AiConvertor.Api.Contracts.Consumers;

/// <summary>
/// Bir ortamın erişim token'ı imza anahtarı; özel ve genel anahtar içermez. Ortamda en çok iki anahtar bulunur: etkin
/// anahtar ve bir önceki.
/// </summary>
public sealed record SigningKeyResource
{
    /// <summary>Anahtar kimliği (JWS <c>kid</c>).</summary>
    public required string Kid { get; init; }

    public required string Environment { get; init; }

    /// <summary>İmza algoritması (<c>ES256</c>).</summary>
    public required string Algorithm { get; init; }

    public required DateTimeOffset CreatedAt { get; init; }

    /// <summary>Yeni token'lar bu anahtarla imzalanıyorsa true.</summary>
    public required bool Active { get; init; }
}
