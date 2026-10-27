using System.Text;
using System.Text.Json;

namespace AiConvertor.ControlPlane.Documents;

/// <summary>
/// Sayaç bölümü anahtarı belgesi (kind <c>system</c>, ortam <c>""</c>, id <see cref="DocumentKinds.CounterPartitionKeyId"/>;
/// docs/anahtar-yonetimi.md "Sayaç bölümü anahtarı", K-027). <see cref="Key"/>, 32 baytlık anahtarın base64 yazımının
/// <c>enc:v1:…</c> zarfıdır; associated data <see cref="AssociatedData"/>'dır. <see cref="object.ToString"/> alanları
/// yazmaz.
/// </summary>
internal sealed record CounterPartitionKeyDocument
{
    /// <summary>Şifreli anahtarın alan koordinatı: <c>system//counter-partition-key#key</c>.</summary>
    internal const string AssociatedData = DocumentKinds.System + "//" + DocumentKinds.CounterPartitionKeyId + "#key";

    /// <summary>Zarf şifreli anahtar (base64 metninin <c>enc:v1:…</c> zarfı).</summary>
    public required string Key { get; init; }

    public string ToJson() => JsonSerializer.Serialize(this, ControlPlaneJsonContext.Default.CounterPartitionKeyDocument);

    private bool PrintMembers(StringBuilder builder) => false;
}
