using AiConvertor.ControlPlane.Documents;
using AiConvertor.Core.Sync;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Tracing;

/// <summary>
/// Ortamın izleme oturumu (docs/senkron-protokolu.md "İzleme komutu", K-036 (e)). Oturum ortam başına tek
/// <see cref="TracingDocument"/>'tır; <c>tracing_id</c> kalıcı ve monotondur: her başlatma, etkin oturumu kapatan durdurma
/// ve ortam silme aynı yazma işleminde onu 1 artırır. Değişim zamanla değil belirteçle anlaşılır: saat ilerlemeden yapılan
/// iki başlatma da Worker'a ulaşır. Bitiş kontrol düzleminin saatiyle hesaplanır; Worker'a kalan süre gider.
/// </summary>
internal static class TracingSessions
{
    /// <summary>Ortamın oturumu; belge yoksa null. Belge okunamıyorsa fırlatır (fail-closed, istekte 500).</summary>
    public static async Task<TracingDocument?> ReadAsync(IConfigTransaction transaction, string environment,
        ILogger logger, CancellationToken ct) => (await GetAsync(transaction, environment, logger, ct)).Session;

    /// <summary>
    /// Yeni oturum başlatır: bitiş <paramref name="now"/> + <see cref="SyncProtocol.TracingDuration"/>; önceki oturumun
    /// yerini alır. Yalnız yazma işleminde çağrılır.
    /// </summary>
    public static async Task<TracingDocument> StartAsync(IConfigTransaction transaction, string environment,
        string? proxyId, string actor, DateTimeOffset now, ILogger logger, CancellationToken ct)
    {
        var (stored, current) = await GetAsync(transaction, environment, logger, ct);
        var session = new TracingDocument
        {
            TracingId = NextId(current),
            ProxyId = proxyId,
            StartedAt = now,
            Until = now + SyncProtocol.TracingDuration,
            StartedBy = actor,
        };
        await WriteAsync(transaction, environment, stored, session, ct);
        return session;
    }

    /// <summary>
    /// <paramref name="now"/> anında etkin oturumu kapatır ve kapanan oturumu döndürür; etkin oturum yoksa null döner ve
    /// yazmaz. Yalnız yazma işleminde çağrılır.
    /// </summary>
    public static async Task<TracingDocument?> StopAsync(IConfigTransaction transaction, string environment,
        DateTimeOffset now, ILogger logger, CancellationToken ct)
    {
        var (stored, current) = await GetAsync(transaction, environment, logger, ct);
        if (current is null || !current.IsActiveAt(now))
        {
            return null;
        }

        await WriteAsync(transaction, environment, stored, new TracingDocument { TracingId = NextId(current) }, ct);
        return current;
    }

    /// <summary>
    /// Ortam silme: belge varsa oturum kapanır ve belirteç 1 artar; yoksa belge yazılmaz. Yeniden kurulan ortamın oturumu
    /// eski enkarnasyonun belirteciyle karışmaz (K-021 emsali, kimlik nesli gibi).
    /// </summary>
    public static async Task CloseAsync(IConfigTransaction transaction, string environment, ILogger logger,
        CancellationToken ct)
    {
        var (stored, current) = await GetAsync(transaction, environment, logger, ct);
        if (current is not null)
        {
            await WriteAsync(transaction, environment, stored, new TracingDocument { TracingId = NextId(current) }, ct);
        }
    }

    /// <summary>Oturumun belirteci; belge yoksa 0.</summary>
    public static long IdOf(TracingDocument? session) => session?.TracingId ?? 0;

    /// <summary>
    /// Worker'a yazılan <c>tracing</c> satırı: belirteç, oturum etkinse <c>proxy_id</c> ve kalan süre
    /// (<see cref="RemainingSeconds"/>).
    /// </summary>
    public static SyncEvent Event(TracingDocument? session, DateTimeOffset now)
    {
        var seconds = RemainingSeconds(session, now);
        return new SyncEvent
        {
            Type = SyncEventTypes.Tracing,
            TracingId = IdOf(session),
            ProxyId = seconds > 0 ? session!.ProxyId : null,
            TracingSeconds = seconds,
        };
    }

    /// <summary>
    /// Kalan süre: oturum etkinse ⌈until − now⌉ sn, 1 ile <see cref="SyncProtocol.MaxTracingSeconds"/> arasına
    /// sınırlanır; değilse 0.
    /// </summary>
    public static int RemainingSeconds(TracingDocument? session, DateTimeOffset now)
    {
        if (session?.Until is not { } until || until <= now)
        {
            return 0;
        }

        var ticks = (until - now).Ticks;
        var seconds = (ticks + TimeSpan.TicksPerSecond - 1) / TimeSpan.TicksPerSecond;
        return (int)Math.Clamp(seconds, 1, SyncProtocol.MaxTracingSeconds);
    }

    private static long NextId(TracingDocument? current) => checked(IdOf(current) + 1);

    private static async Task<(StoredDocument? Stored, TracingDocument? Session)> GetAsync(
        IConfigTransaction transaction, string environment, ILogger logger, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(transaction);
        ArgumentException.ThrowIfNullOrEmpty(environment);
        var stored = await transaction.GetDocumentAsync(DocumentKinds.Tracing, environment,
            DocumentKinds.TracingSessionId, ct);
        return (stored, stored is null ? null : TracingDocument.Read(stored, logger));
    }

    // Tek yazıcı kuralıyla okunan belge commit'e dek değişmez; iki yazım da yalnız tutarsız depoda başarısız olur.
    private static async Task WriteAsync(IConfigTransaction transaction, string environment, StoredDocument? stored,
        TracingDocument session, CancellationToken ct)
    {
        var write = new DocumentWrite(DocumentKinds.Tracing, environment, DocumentKinds.TracingSessionId,
            DocumentKinds.CurrentVersion, session.ToJson());
        var written = stored is null
            ? await transaction.TryInsertDocumentAsync(write, ct)
            : await transaction.TryUpdateDocumentAsync(write, stored.Version, ct) is not null;
        if (!written)
        {
            throw new InvalidOperationException("The tracing session could not be written.");
        }
    }
}
