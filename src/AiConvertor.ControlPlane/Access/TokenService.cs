using System.Buffers;
using System.Buffers.Text;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using AiConvertor.Api.Contracts.Common;
using AiConvertor.ControlPlane.Audit;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Access;

/// <summary>Kimliği doğrulanmış çağıranın talep tipleri.</summary>
internal static class AccessClaims
{
    /// <summary>Audit kimliği: oturumda <c>user:&lt;ad&gt;</c>, API token'ında <c>token:&lt;id&gt;</c>.</summary>
    public const string Actor = AuditLog.ActorClaimType;

    public const string Role = ClaimTypes.Role;
    public const string TokenId = "aic:token_id";
    public const string TokenKind = "aic:token_kind";
    public const string User = "aic:user";
}

/// <summary>Üretilen token: istemciye bir kez gösterilen değer ve saklanan belge. ToString token'ı yazmaz.</summary>
internal sealed record IssuedToken(string Id, string Token, TokenDocument Document)
{
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Id = ").Append(Id);
        return true;
    }
}

/// <summary>
/// Opak Bearer token'ları: <c>aic_&lt;id&gt;_&lt;secret&gt;</c>; id 16 küçük harf hex (8 rastgele bayt), secret 43
/// karakter dolgusuz base64url (32 rastgele bayt), toplam 64 karakter. Depoda yalnız secret'ın hash'i saklanır
/// (<see cref="TokenDocument"/>). Token, secret ve hash loglara, audit'e ve hata mesajlarına yazılmaz.
/// </summary>
internal sealed class TokenService(IConfigStore store, TimeProvider time, ILogger<TokenService> logger)
{
    internal const string Prefix = "aic_";
    internal const int IdLength = 16;
    internal const int SecretLength = 43;
    internal const int TokenLength = 64;
    internal const string SessionName = "session";

    internal static readonly TimeSpan SessionLifetime = TimeSpan.FromHours(8);

    private const int IdBytes = 8;
    private const int SecretBytes = 32;

    private static readonly SearchValues<char> LowerHex = SearchValues.Create("0123456789abcdef");
    private static readonly SearchValues<char> Base64UrlChars =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");

    /// <summary>Yeni token üretir ve belgesini <paramref name="transaction"/>'a ekler; oluşturma anı şimdidir.</summary>
    public async Task<IssuedToken> IssueAsync(IConfigTransaction transaction, string kind, string name, ManagementRole role,
        string? user, TimeSpan lifetime, string createdBy, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(transaction);
        Span<byte> random = stackalloc byte[IdBytes + SecretBytes];
        RandomNumberGenerator.Fill(random);
        var id = Convert.ToHexStringLower(random[..IdBytes]);
        var secret = Base64Url.EncodeToString(random[IdBytes..]);
        CryptographicOperations.ZeroMemory(random);

        var now = time.GetUtcNow();
        var document = new TokenDocument
        {
            Hash = Convert.ToHexStringLower(HashSecret(secret)),
            Name = name,
            Role = role.Name(),
            Kind = kind,
            User = user,
            CreatedAt = now,
            ExpiresAt = now + lifetime,
            CreatedBy = createdBy,
        };

        // 64 bitlik rastgele kimlikte çakışma pratikte olmaz; olursa istek 500 ile biter ve hiçbir şey yazılmaz.
        if (!await transaction.TryInsertDocumentAsync(
                new DocumentWrite(DocumentKinds.Token, "", id, DocumentKinds.CurrentVersion, document.ToJson()), ct))
        {
            throw new InvalidOperationException("A token with the generated id already exists.");
        }

        return new IssuedToken(id, Prefix + id + "_" + secret, document);
    }

    /// <summary>
    /// Token'ı doğrular ve çağıranın kimliğini döndürür. Biçim bozuksa, belge yoksa, süresi dolmuşsa
    /// (<c>now &gt;= expires_at</c>) ya da hash farklıysa null döner; nedenler dışarıdan ayırt edilemez.
    /// </summary>
    public async Task<ClaimsPrincipal?> AuthenticateAsync(string token, string authenticationType, CancellationToken ct)
    {
        if (!TryParse(token, out var id, out var secret))
        {
            return null;
        }

        StoredDocument? stored;
        await using (var transaction = await store.BeginAsync(StoreAccess.Read, ct))
        {
            stored = await transaction.GetDocumentAsync(DocumentKinds.Token, "", id, ct);
        }

        if (stored is null)
        {
            return null;
        }

        var document = TokenDocument.Read(stored, logger);
        if (time.GetUtcNow() >= document.ExpiresAt || !HashMatches(secret, document.Hash))
        {
            return null;
        }

        return CreatePrincipal(id, document, authenticationType);
    }

    /// <summary>Yalnız biçimi denetler: önek, 16 küçük harf hex id, <c>_</c>, 43 karakter base64url secret.</summary>
    internal static bool TryParse(string? token, out string id, out string secret)
    {
        id = secret = "";
        if (token is not { Length: TokenLength }
            || !token.StartsWith(Prefix, StringComparison.Ordinal)
            || token[Prefix.Length + IdLength] != '_')
        {
            return false;
        }

        var idPart = token.AsSpan(Prefix.Length, IdLength);
        var secretPart = token.AsSpan(Prefix.Length + IdLength + 1);
        if (idPart.ContainsAnyExcept(LowerHex) || secretPart.ContainsAnyExcept(Base64UrlChars))
        {
            return false;
        }

        id = idPart.ToString();
        secret = secretPart.ToString();
        return true;
    }

    /// <summary>Secret'ın UTF-8 baytlarının SHA-256'sı.</summary>
    internal static byte[] HashSecret(string secret) => SHA256.HashData(Encoding.UTF8.GetBytes(secret));

    /// <summary>
    /// Talepler: <c>aic:actor</c>, rol, <c>aic:token_id</c>, <c>aic:token_kind</c> ve oturumda <c>aic:user</c>. Rolü ya da
    /// oturum kullanıcısı geçersiz belge null döner (fail-closed).
    /// </summary>
    internal static ClaimsPrincipal? CreatePrincipal(string id, TokenDocument document, string authenticationType)
    {
        ArgumentNullException.ThrowIfNull(document);
        var session = string.Equals(document.Kind, TokenKinds.Session, StringComparison.Ordinal);
        if (!ManagementRoleNames.TryParse(document.Role, out _) || (session && string.IsNullOrEmpty(document.User)))
        {
            return null;
        }

        var claims = new List<Claim>(5)
        {
            new(AccessClaims.Actor, session ? "user:" + document.User : "token:" + id),
            new(AccessClaims.Role, document.Role),
            new(AccessClaims.TokenId, id),
            new(AccessClaims.TokenKind, document.Kind),
        };
        if (document.User is { } user)
        {
            claims.Add(new Claim(AccessClaims.User, user));
        }

        return new ClaimsPrincipal(new ClaimsIdentity(claims, authenticationType, AccessClaims.Actor, AccessClaims.Role));
    }

    // Saklanan hex çözülür ve baytlar sabit zamanlı karşılaştırılır; bozuk hash eşleşmez.
    private static bool HashMatches(string secret, string storedHex)
    {
        Span<byte> expected = stackalloc byte[SHA256.HashSizeInBytes];
        if (storedHex.Length != 2 * SHA256.HashSizeInBytes
            || Convert.FromHexString(storedHex, expected, out _, out var written) != OperationStatus.Done
            || written != expected.Length)
        {
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(HashSecret(secret), expected);
    }
}
