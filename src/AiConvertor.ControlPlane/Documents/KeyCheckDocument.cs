namespace AiConvertor.ControlPlane.Documents;

/// <summary>
/// Anahtar denetimi belgesi (kind <c>system</c>, ortam <c>""</c>, id <c>key-check</c>): bilinen bir düz metnin şifreli
/// hali. Başlatıcı onu çözerek master key'in veritabanıyla eşleştiğini denetler.
/// </summary>
internal sealed record KeyCheckDocument
{
    internal const string Id = "key-check";
    internal const string Plaintext = "aiconvertor-key-check";

    /// <summary>Şifreli değerin alan koordinatı: <c>system//key-check#value</c>.</summary>
    internal const string AssociatedData = DocumentKinds.System + "//" + Id + "#value";

    /// <summary><c>enc:v1:…</c> biçiminde şifreli <see cref="Plaintext"/>.</summary>
    public required string Value { get; init; }
}
