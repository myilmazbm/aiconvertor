using System.Text;
using System.Text.Json;

namespace AiConvertor.ControlPlane.Documents;

/// <summary>
/// İç CA belgesi (kind <c>system</c>, ortam <c>""</c>, id <see cref="DocumentKinds.InternalCaId"/>; docs/anahtar-yonetimi.md
/// "İç CA"). <see cref="PrivateKey"/>, PKCS#8 özel anahtarın base64 yazımının <c>enc:v1:…</c> zarfıdır; associated data
/// <see cref="AssociatedData"/>'dır. <see cref="object.ToString"/> alanları yazmaz.
/// </summary>
internal sealed record InternalCaDocument
{
    /// <summary>Şifreli özel anahtarın alan koordinatı: <c>system//internal-ca#private_key</c>.</summary>
    internal const string AssociatedData = DocumentKinds.System + "//" + DocumentKinds.InternalCaId + "#private_key";

    /// <summary>CA sertifikası: tek bir <c>CERTIFICATE</c> PEM bloğu.</summary>
    public required string CertificatePem { get; init; }

    /// <summary>Zarf şifreli PKCS#8 özel anahtar (base64 metninin <c>enc:v1:…</c> zarfı).</summary>
    public required string PrivateKey { get; init; }

    public string ToJson() => JsonSerializer.Serialize(this, ControlPlaneJsonContext.Default.InternalCaDocument);

    private bool PrintMembers(StringBuilder builder) => false;
}
