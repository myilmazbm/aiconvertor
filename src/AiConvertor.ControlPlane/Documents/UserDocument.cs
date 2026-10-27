using System.Text;
using System.Text.Json;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Documents;

/// <summary>
/// Yerel kullanıcı belgesi (kind <c>user</c>, ortam <c>""</c>, id kullanıcı adı; M4'te yalnız <c>admin</c>). Parola
/// yalnız PBKDF2 hash'i olarak saklanır; <see cref="object.ToString"/> hash'i yazmaz.
/// </summary>
internal sealed record UserDocument
{
    internal const string AdminId = "admin";

    /// <summary><c>pbkdf2-sha256$&lt;iterasyon&gt;$&lt;tuz&gt;$&lt;hash&gt;</c>.</summary>
    public required string PasswordHash { get; init; }

    public required string Role { get; init; }

    public required DateTimeOffset CreatedAt { get; init; }

    public required DateTimeOffset PasswordChangedAt { get; init; }

    public string ToJson() => JsonSerializer.Serialize(this, ControlPlaneJsonContext.Default.UserDocument);

    /// <summary>Belgeyi katı okur; sürüm farklıysa ya da JSON bozuksa fırlatır (fail-closed, istekte 500).</summary>
    public static UserDocument Read(StoredDocument document, ILogger logger)
    {
        DocumentKinds.EnsureSchemaVersion(document, DocumentKinds.CurrentVersion, logger);
        return JsonSerializer.Deserialize(document.Json, ControlPlaneJsonContext.Default.UserDocument)
            ?? throw new JsonException("The user document is null.");
    }

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Role = ").Append(Role);
        return true;
    }
}
