using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Sync;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Documents;

/// <summary>
/// Worker kayıt token'ı belgesi (kind <see cref="DocumentKinds.EnrollmentToken"/>, ortam <c>""</c>, id token kimliği;
/// sürüm <see cref="DocumentKinds.CurrentVersion"/>). Token metni ve secret saklanmaz; <see cref="SecretHash"/> secret'ın
/// (32 bayt) SHA-256 özetinin dolgusuz base64url yazımıdır. Token'ın bağlı olduğu ortam belge anahtarında değil
/// <see cref="Environment"/>'tadır: kimliksiz <c>enroll</c> belgeyi yalnız token id'siyle tek okumada bulur.
/// <see cref="object.ToString"/> özeti yazmaz.
/// </summary>
internal sealed record EnrollmentTokenDocument
{
    /// <summary>Token'la kayıt olan Worker'ın ortamı.</summary>
    public required string Environment { get; init; }

    /// <summary>Secret'ın SHA-256 özeti, dolgusuz base64url (43 karakter).</summary>
    public required string SecretHash { get; init; }

    /// <summary>Bu andan itibaren (<c>now &gt;= expires_at</c>) token geçersizdir.</summary>
    public required DateTimeOffset ExpiresAt { get; init; }

    /// <summary>Kayıt olan Worker'ın görünen adı; verilmediyse yoktur.</summary>
    public string? WorkerName { get; init; }

    /// <summary>Token'ı üreten çağıranın audit kimliği (ör. <c>user:admin</c>).</summary>
    public required string CreatedBy { get; init; }

    /// <summary>Token'ın belgesini kurar; özet token'ın secret'ından hesaplanır.</summary>
    public static EnrollmentTokenDocument Create(EnrollmentToken token, string environment, DateTimeOffset expiresAt,
        string? workerName, string createdBy)
    {
        ArgumentNullException.ThrowIfNull(token);
        return new EnrollmentTokenDocument
        {
            Environment = environment,
            SecretHash = Base64Url.EncodeToString(token.ComputeSecretHash()),
            ExpiresAt = expiresAt,
            WorkerName = workerName,
            CreatedBy = createdBy,
        };
    }

    /// <summary>Token <paramref name="now"/> anında geçerliyse (süresi dolmamış) ve secret'ı özetle eşleşiyorsa true.</summary>
    public bool Accepts(EnrollmentToken token, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(token);
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];

        // Okuma özeti doğruladı; burada çözülemeyen özet hiçbir secret'la eşleşmez (fail-closed).
        return now < ExpiresAt
            && Base64Url.DecodeFromChars(SecretHash, hash, out _, out var written) == OperationStatus.Done
            && written == hash.Length
            && token.SecretMatches(hash);
    }

    public string ToJson() => JsonSerializer.Serialize(this, ControlPlaneJsonContext.Default.EnrollmentTokenDocument);

    /// <summary>
    /// Belgeyi katı okur. Sürüm farklıysa, JSON bozuksa, ortam adı kimlik kuralına uymuyorsa ya da özet 32 baytın
    /// kanonik base64url yazımı değilse fırlatır (fail-closed, istekte 500); mesaj belge içeriğini taşımaz.
    /// </summary>
    public static EnrollmentTokenDocument Read(StoredDocument document, ILogger logger)
    {
        DocumentKinds.EnsureSchemaVersion(document, DocumentKinds.CurrentVersion, logger);
        var content = JsonSerializer.Deserialize(document.Json, ControlPlaneJsonContext.Default.EnrollmentTokenDocument)
            ?? throw new JsonException("The enrollment token document is null.");
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        if (!ConfigNames.IsIdentifier(content.Environment)
            || content.SecretHash.Length != Base64Url.GetEncodedLength(SHA256.HashSizeInBytes)
            || Base64Url.DecodeFromChars(content.SecretHash, hash, out _, out var written) != OperationStatus.Done
            || written != hash.Length
            || !string.Equals(Base64Url.EncodeToString(hash), content.SecretHash, StringComparison.Ordinal))
        {
            throw new JsonException("The enrollment token document is not valid.");
        }

        return content;
    }

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Environment = ").Append(Environment).Append(", WorkerName = ").Append(WorkerName);
        return true;
    }
}
