using System.Text;
using System.Text.Json;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Documents;

/// <summary>
/// Token belgesi (kind <c>token</c>, ortam <c>""</c>, id token kimliği). Secret saklanmaz; <see cref="Hash"/> secret'ın
/// UTF-8 baytlarının SHA-256'sıdır (küçük harf hex). <see cref="object.ToString"/> hash'i yazmaz.
/// </summary>
internal sealed record TokenDocument
{
    public required string Hash { get; init; }

    public required string Name { get; init; }

    public required string Role { get; init; }

    /// <summary><c>TokenKinds</c> değerlerinden biri.</summary>
    public required string Kind { get; init; }

    /// <summary>Oturum token'ının kullanıcısı; API token'ında yoktur.</summary>
    public string? User { get; init; }

    public required DateTimeOffset CreatedAt { get; init; }

    /// <summary>Bu andan itibaren (<c>now &gt;= expires_at</c>) token geçersizdir.</summary>
    public required DateTimeOffset ExpiresAt { get; init; }

    public required string CreatedBy { get; init; }

    public string ToJson() => JsonSerializer.Serialize(this, ControlPlaneJsonContext.Default.TokenDocument);

    /// <summary>Belgeyi katı okur; sürüm farklıysa ya da JSON bozuksa fırlatır (fail-closed, istekte 500).</summary>
    public static TokenDocument Read(StoredDocument document, ILogger logger)
    {
        DocumentKinds.EnsureSchemaVersion(document, DocumentKinds.CurrentVersion, logger);
        return JsonSerializer.Deserialize(document.Json, ControlPlaneJsonContext.Default.TokenDocument)
            ?? throw new JsonException("The token document is null.");
    }

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Name = ").Append(Name).Append(", Role = ").Append(Role).Append(", Kind = ").Append(Kind);
        return true;
    }
}
