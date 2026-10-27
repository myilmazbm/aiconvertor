using System.Text.Json;
using AiConvertor.Core.Configuration;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Documents;

/// <summary>
/// Ortamın izleme oturumu (kind <see cref="DocumentKinds.Tracing"/>, ortam ortam adı, id
/// <see cref="DocumentKinds.TracingSessionId"/>; sürüm <see cref="DocumentKinds.CurrentVersion"/>; K-036 (e)). Belge ilk
/// başlatmayla yazılır; yoksa <c>tracing_id</c> 0'dır. Durdurulan oturumun belgesi yalnız <see cref="TracingId"/>'yi taşır;
/// süresi dolan oturumun alanları kalır ve oturum <see cref="Until"/>'e göre kapalı sayılır.
/// </summary>
internal sealed record TracingDocument
{
    /// <summary>Oturumun değişim belirteci, ≥ 1; her başlatma, durdurma ve ortam silme 1 artırır.</summary>
    public required long TracingId { get; init; }

    /// <summary>Proxy süzgeci; yoksa bütün proxy'ler izlenir.</summary>
    public string? ProxyId { get; init; }

    public DateTimeOffset? StartedAt { get; init; }

    /// <summary>Oturumun bitişi (kontrol düzleminin saati); durdurulan oturumda yoktur.</summary>
    public DateTimeOffset? Until { get; init; }

    /// <summary>Oturumu başlatan aktör (audit aktörüyle aynı kural).</summary>
    public string? StartedBy { get; init; }

    /// <summary>Oturum <paramref name="now"/> anında açık mı: <c>until &gt; now</c>.</summary>
    public bool IsActiveAt(DateTimeOffset now) => Until is { } until && until > now;

    public string ToJson() => JsonSerializer.Serialize(this, ControlPlaneJsonContext.Default.TracingDocument);

    /// <summary>
    /// Belgeyi katı okur. Sürüm farklıysa, JSON bozuksa, belirteç 1'den küçükse ya da belge ne açık (başlangıç, bitiş ve
    /// aktör var) ne de durdurulmuş (yalnız belirteç var) oturumsa fırlatır (fail-closed, istekte 500).
    /// </summary>
    public static TracingDocument Read(StoredDocument document, ILogger logger)
    {
        DocumentKinds.EnsureSchemaVersion(document, DocumentKinds.CurrentVersion, logger);
        var content = JsonSerializer.Deserialize(document.Json, ControlPlaneJsonContext.Default.TracingDocument)
            ?? throw new JsonException("The tracing document is null.");
        var open = content is { StartedAt: not null, Until: not null, StartedBy: not null }
            && (content.ProxyId is null || ConfigNames.IsIdentifier(content.ProxyId));
        var stopped = content is { StartedAt: null, Until: null, StartedBy: null, ProxyId: null };
        return content.TracingId >= 1 && (open || stopped)
            ? content
            : throw new JsonException("The tracing document is not valid.");
    }
}
