using System.Text;
using System.Text.Json;
using AiConvertor.Core.Sync;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Documents;

/// <summary>
/// Bir tüketicinin bir ortamdaki kimlik bilgileri (kind <see cref="DocumentKinds.CredentialSet"/>, ortam ortam adı, id
/// tüketici id'si; sürüm <see cref="DocumentKinds.CurrentVersion"/>). Secret saklanmaz; her kimlik bilgisi yalnız
/// özetini taşır (FR-10.5, K-028 (c)). Son kimlik bilgisi silinince belge de silinir; boş küme yazılmaz.
/// <see cref="object.ToString"/> özetleri yazmaz.
/// </summary>
internal sealed record CredentialSetDocument
{
    public required IReadOnlyList<CredentialEntry> Credentials { get; init; }

    public string ToJson() => JsonSerializer.Serialize(this, ControlPlaneJsonContext.Default.CredentialSetDocument);

    /// <summary>
    /// Belgeyi katı okur. Sürüm farklıysa, JSON bozuksa, liste boşsa ya da null öğe, bilinmeyen tür veya türüne uymayan
    /// <c>token_ttl_seconds</c> (yalnız <c>client</c>'ta bulunur) taşıyorsa fırlatır (fail-closed, istekte 500); mesaj
    /// belge içeriğini taşımaz.
    /// </summary>
    public static CredentialSetDocument Read(StoredDocument document, ILogger logger)
    {
        DocumentKinds.EnsureSchemaVersion(document, DocumentKinds.CurrentVersion, logger);
        var content = JsonSerializer.Deserialize(document.Json, ControlPlaneJsonContext.Default.CredentialSetDocument)
            ?? throw new JsonException("The credential set document is null.");

        // RespectNullableAnnotations liste öğelerine uygulanmaz; null öğe burada reddedilir.
        return content.Credentials.Count > 0 && content.Credentials.All(c => c is not null
            && IdentitySetRules.CredentialTypes.Contains(c.Type, StringComparer.Ordinal)
            && (c.TokenTtlSeconds is not null) == (c.Type is IdentitySetRules.ClientCredential))
            ? content
            : throw new JsonException("The credential set document is not valid.");
    }

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Credentials = ").Append(Credentials.Count);
        return true;
    }
}

/// <summary>
/// <see cref="CredentialSetDocument"/>'taki bir kimlik bilgisi. <see cref="Hash"/> <c>CredentialSecrets.Hash</c>
/// çıktısıdır (<c>s1:</c>, 46 karakter): API anahtarında anahtarın tam metninin, Basic ve istemcide secret'ın özeti.
/// <see cref="object.ToString"/> özeti yazmaz.
/// </summary>
internal sealed record CredentialEntry
{
    /// <summary>Kimlik bilgisi id'si: 32 küçük harf hex, olasılıksal benzersiz (K-028 (g)).</summary>
    public required string Id { get; init; }

    /// <summary><see cref="IdentitySetRules.CredentialTypes"/>'tan biri.</summary>
    public required string Type { get; init; }

    public required string Hash { get; init; }

    public required DateTimeOffset CreatedAt { get; init; }

    /// <summary>Kimlik bilgisini oluşturan çağıranın audit kimliği.</summary>
    public required string CreatedBy { get; init; }

    /// <summary>Erişim token'ı ömrü (saniye); yalnız <c>client</c>'ta vardır.</summary>
    public int? TokenTtlSeconds { get; init; }

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Id = ").Append(Id).Append(", Type = ").Append(Type);
        return true;
    }
}
