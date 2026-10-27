using System.Text.Json;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Documents;

/// <summary>
/// Tüketici belgesi (kind <see cref="DocumentKinds.Consumer"/>, ortam <c>""</c>, id tüketici id'si; sürüm
/// <see cref="DocumentKinds.CurrentVersion"/>). Tüketici ortamlar üstüdür (spec §6.2, K-028 (b)); kimlik bilgileri ortam
/// başına <see cref="CredentialSetDocument"/>'tadır. Id değişmez ve güncelleme yoktur (FR-10.4).
/// </summary>
internal sealed record ConsumerDocument
{
    public required DateTimeOffset CreatedAt { get; init; }

    /// <summary>Tüketiciyi oluşturan çağıranın audit kimliği (ör. <c>user:admin</c>).</summary>
    public required string CreatedBy { get; init; }

    public string ToJson() => JsonSerializer.Serialize(this, ControlPlaneJsonContext.Default.ConsumerDocument);

    /// <summary>Belgeyi katı okur; sürüm farklıysa ya da JSON bozuksa fırlatır (fail-closed, istekte 500).</summary>
    public static ConsumerDocument Read(StoredDocument document, ILogger logger)
    {
        DocumentKinds.EnsureSchemaVersion(document, DocumentKinds.CurrentVersion, logger);
        return JsonSerializer.Deserialize(document.Json, ControlPlaneJsonContext.Default.ConsumerDocument)
            ?? throw new JsonException("The consumer document is null.");
    }
}

/// <summary>
/// Kurulumdaki tüketici sayısı (kind <see cref="DocumentKinds.ConsumerMeta"/>, ortam <c>""</c>, id
/// <see cref="DocumentKinds.ConsumerMetaId"/>). Tüketici oluşturma ve silmeyle aynı işlemde güncellenir; sınır denetimi
/// tüketicileri saymadan O(1) yapılır. Belge yoksa sayı 0'dır.
/// </summary>
internal sealed record ConsumerMetaDocument
{
    /// <summary>Kurulumdaki tüketici sayısı, ≥ 0.</summary>
    public required int Count { get; init; }

    public string ToJson() => JsonSerializer.Serialize(this, ControlPlaneJsonContext.Default.ConsumerMetaDocument);

    /// <summary>Belgeyi katı okur; sürüm farklıysa, JSON bozuksa ya da sayı negatifse fırlatır (fail-closed, istekte 500).</summary>
    public static ConsumerMetaDocument Read(StoredDocument document, ILogger logger)
    {
        DocumentKinds.EnsureSchemaVersion(document, DocumentKinds.CurrentVersion, logger);
        var content = JsonSerializer.Deserialize(document.Json, ControlPlaneJsonContext.Default.ConsumerMetaDocument)
            ?? throw new JsonException("The consumer meta document is null.");
        return content.Count >= 0 ? content : throw new JsonException("The consumer meta document is not valid.");
    }
}
