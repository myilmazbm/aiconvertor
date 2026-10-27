using System.Text;
using System.Text.Json;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Documents;

/// <summary>
/// Ortamın ES256 imza anahtarı belgesi (kind <see cref="DocumentKinds.SigningKey"/>, ortam ortam adı, id <c>kid</c>;
/// sürüm <see cref="DocumentKinds.CurrentVersion"/>; docs/kimlik.md "İmza anahtarı yaşam döngüsü"). Etkin anahtar
/// <see cref="PrivateKey"/> taşır: PKCS#8 baytlarının base64 yazımının <c>enc:v1:…</c> zarfı, associated data
/// <c>signing_key/&lt;ortam&gt;/&lt;kid&gt;#private_key</c>. Pasif anahtarda özel anahtar yoktur (MR-15 en az yetki).
/// <see cref="object.ToString"/> anahtarları yazmaz.
/// </summary>
internal sealed record SigningKeyDocument
{
    /// <summary>Şifreli özel anahtarın alan adı (associated data'nın <c>#</c> sonrası).</summary>
    internal const string PrivateKeyField = "private_key";

    public required DateTimeOffset CreatedAt { get; init; }

    /// <summary>Anahtarı üreten çağıranın audit kimliği (ör. <c>user:admin</c>).</summary>
    public required string CreatedBy { get; init; }

    /// <summary>Yeni token'lar bu anahtarla imzalanıyorsa true.</summary>
    public required bool Active { get; init; }

    /// <summary>Zarf şifreli PKCS#8 özel anahtar; yalnız etkin anahtarda vardır.</summary>
    public string? PrivateKey { get; init; }

    /// <summary>SPKI genel anahtarın base64 yazımı; düz metindir.</summary>
    public required string PublicKey { get; init; }

    public string ToJson() => JsonSerializer.Serialize(this, ControlPlaneJsonContext.Default.SigningKeyDocument);

    /// <summary>
    /// Belgeyi katı okur. Sürüm farklıysa, JSON bozuksa, genel anahtar boşsa ya da özel anahtarın varlığı
    /// <see cref="Active"/>'e uymuyorsa fırlatır (fail-closed, istekte 500); mesaj belge içeriğini taşımaz. Zarf çözülmez.
    /// </summary>
    public static SigningKeyDocument Read(StoredDocument document, ILogger logger)
    {
        DocumentKinds.EnsureSchemaVersion(document, DocumentKinds.CurrentVersion, logger);
        var content = JsonSerializer.Deserialize(document.Json, ControlPlaneJsonContext.Default.SigningKeyDocument)
            ?? throw new JsonException("The signing key document is null.");
        return content.Active == (content.PrivateKey is not null) && content.PublicKey.Length > 0
            ? content
            : throw new JsonException("The signing key document is not valid.");
    }

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Active = ").Append(Active ? "true" : "false");
        return true;
    }
}
