using System.Text;
using System.Text.Json;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Documents;

/// <summary>
/// Değişken belgesi (kind <c>variable</c>, ortam <c>""</c> ya da ortam adı, id değişken adı; docs/yonetim-api.md
/// "Değişkenler"). Secret değişkende <see cref="Value"/> <c>enc:v1:…</c> zarfıdır; associated data
/// <c>variable/&lt;ortam&gt;/&lt;ad&gt;#value</c>'dur. <see cref="object.ToString"/> değeri yazmaz.
/// </summary>
internal sealed record VariableDocument
{
    /// <summary>Şifreli değerin alan adı (associated data'nın <c>#</c> sonrası).</summary>
    internal const string ValueField = "value";

    public required bool Secret { get; init; }

    /// <summary>Düz değer ya da secret değişkende zarf.</summary>
    public required string Value { get; init; }

    public string ToJson() => JsonSerializer.Serialize(this, ControlPlaneJsonContext.Default.VariableDocument);

    /// <summary>Belgeyi katı okur; sürüm farklıysa ya da JSON bozuksa fırlatır (fail-closed, istekte 500).</summary>
    public static VariableDocument Read(StoredDocument document, ILogger logger)
    {
        DocumentKinds.EnsureSchemaVersion(document, DocumentKinds.CurrentVersion, logger);
        return JsonSerializer.Deserialize(document.Json, ControlPlaneJsonContext.Default.VariableDocument)
            ?? throw new JsonException("The variable document is null.");
    }

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Secret = ").Append(Secret ? "true" : "false");
        return true;
    }
}
