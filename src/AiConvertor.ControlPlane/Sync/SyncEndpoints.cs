using System.Globalization;
using AiConvertor.ControlPlane.Configuration;
using AiConvertor.ControlPlane.Consumers;
using AiConvertor.ControlPlane.Deployment;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Tracing;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Sync;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;
using Microsoft.Net.Http.Headers;

namespace AiConvertor.ControlPlane.Sync;

/// <summary>
/// İç protokolün senkron uçları (docs/senkron-protokolu.md "Olay akışı, uzun yoklama, snapshot ve rapor"): olay akışı
/// (<c>events</c>), uzun yoklama (<c>poll</c>), etkin revizyonun içeriği (<c>snapshot</c>) ve rapor (<c>report</c>).
/// Dördü de Worker sertifikası ister; Worker yalnız kendi ortamını görür (MR-4).
/// </summary>
/// <remarks>
/// Doğru kaynak depodur: etkin revizyon, (istek <c>identity_since</c> taşıyorsa) kimlik nesli ve (istek
/// <c>tracing_id</c> taşıyorsa) izleme oturumu her uyanışta aynı okuma işleminde yeniden okunur ve önbelleğe alınmaz.
/// <see cref="RevisionFeed"/>'in tek sinyali üçü için de yalnız beklemeyi kısaltır; sinyalsiz depo değişikliği en geç bir
/// kalp atışı aralığında akışa düşer. Kapanışta
/// (<see cref="IHostApplicationLifetime.ApplicationStopping"/>) akış normal biçimde biter, bekleyen yoklama 204 döner;
/// durdurma kapanış süresini beklemez.
/// </remarks>
internal sealed class SyncEndpoints(
    IConfigStore store,
    EnvironmentRevisions revisions,
    RevisionFeed feed,
    RevisionCodec codec,
    WorkerRegistry registry,
    WorkerStatusTracker tracker,
    SyncRejections rejections,
    IHostApplicationLifetime lifetime,
    TimeProvider time,
    ILogger<SyncEndpoints> logger)
{
    internal const string SinceKey = "since";
    internal const string RevisionKey = "rev";
    internal const int MaxRejectedCodeLength = 64;
    internal const string GzipEncoding = "gzip";

    private static readonly byte[] EmptyObject = "{}"u8.ToArray();
    private static readonly SyncEvent HeartbeatEvent = new() { Type = SyncEventTypes.Heartbeat };

    // Yalnız testler (ActiveHealthMonitor düzeni): kurulan beklemelerin sayısı ve her kurulumda tamamlanan sinyal.
    // FakeTimeProvider'ı ilerleten test, işleyicinin zamanlayıcısı kurulmadan saati ilerletip onu ıskalamasın.
    private long _waits;
    private TaskCompletionSource _waited = NewSignal();

    /// <summary><c>GET /internal/sync/v1/events?since=</c>; yalnız HTTP/2.</summary>
    public InternalEndpoint Events => new(HttpMethods.Get, SyncProtocol.EventsPath, RequiresWorker: true, EventsAsync);

    /// <summary><c>GET /internal/sync/v1/poll?since=</c>; HTTP/1.1 ve HTTP/2.</summary>
    public InternalEndpoint Poll => new(HttpMethods.Get, SyncProtocol.PollPath, RequiresWorker: true, PollAsync);

    /// <summary><c>GET /internal/sync/v1/snapshot?rev=</c>; yalnız etkin revizyon.</summary>
    public InternalEndpoint Snapshot =>
        new(HttpMethods.Get, SyncProtocol.SnapshotPath, RequiresWorker: true, SnapshotAsync);

    /// <summary><c>POST /internal/sync/v1/report</c>; depoya yazmaz.</summary>
    public InternalEndpoint Report => new(HttpMethods.Post, SyncProtocol.ReportPath, RequiresWorker: true, ReportAsync);

    /// <summary>
    /// Olay akışı. Sıra: <c>since</c>, <c>identity_since</c> ve <c>tracing_id</c> (400 <c>invalid_request</c>), HTTP/2
    /// (400 <c>http2_required</c>), 200 ve başlıkların hemen gönderilmesi, döngü. Akış 5 dk sonra, sertifikanın bitiş
    /// anında, kapanışta ya da Worker yeniden denetimden geçemeyince normal biçimde tamamlanır.
    /// </summary>
    internal async Task EventsAsync(InternalRequest request)
    {
        var context = request.Http;
        var worker = WorkerOf(request);
        var query = context.Request.Query;
        if (!TryParseRevision(query[SinceKey], out var since)
            || !TryParseOptional(query[SyncProtocol.IdentitySinceKey], out var identitySince)
            || !TryParseOptional(query[SyncProtocol.TracingIdKey], out var tracingSince))
        {
            await SyncResponses.WriteErrorAsync(context, SyncErrorCodes.InvalidRequest);
            return;
        }

        if (!HttpProtocol.IsHttp2(context.Request.Protocol))
        {
            await SyncResponses.WriteErrorAsync(context, SyncErrorCodes.Http2Required);
            return;
        }

        var certificate = context.Connection.ClientCertificate
            ?? throw new InvalidOperationException("The events endpoint requires a client certificate.");
        var aborted = context.RequestAborted;

        // Süreler mutlak anlardır: bekleme zamanlayıcısı geç kurulsa da saat ilerlemişse hemen uyanılır.
        var start = time.GetUtcNow();
        var end = Min(start + SyncProtocol.EventStreamMaxDuration, worker.NotAfter);
        var heartbeat = start + SyncProtocol.HeartbeatInterval;
        using var wake = CancellationTokenSource.CreateLinkedTokenSource(aborted, lifetime.ApplicationStopping);

        var response = context.Response;
        response.StatusCode = StatusCodes.Status200OK;
        response.ContentType = SyncProtocol.NdjsonMediaType;
        response.Headers.CacheControl = SyncResponses.NoStore;
        await response.StartAsync(aborted);
        await response.Body.FlushAsync(aborted);

        // Worker'a bu akışta en son bildirilen değerler; null nesil "identity_since yok, identity satırı yazılmaz"dır,
        // null oturum "tracing_id yok, tracing satırı yazılmaz"dır. Aynı nesil aynı akışta yeniden gönderilmez: çekimi
        // başarısız olan Worker'ın yeniden denemesi Agent'ındır.
        var last = since;
        var lastGeneration = identitySince;
        var lastTracing = tracingSince;
        while (true)
        {
            // Sinyal görevi okumadan önce alınır; okumadan sonraki dağıtım, kimlik mutasyonu ya da izleme değişikliği
            // bekleme görevini tamamlar.
            var change = feed.GetChangeTask(worker.Environment);
            var state = await ReadStateAsync(worker.Environment, lastGeneration is not null, lastTracing is not null,
                aborted);
            if (lastGeneration is { } known && state.Generation > 0 && state.Generation != known)
            {
                await NdjsonWriter.WriteAsync(response.Body, IdentityEvent(state.Generation), aborted);
                lastGeneration = state.Generation;
            }

            if (lastTracing is { } knownTracing && state.TracingId != knownTracing)
            {
                await NdjsonWriter.WriteAsync(response.Body, TracingSessions.Event(state.Tracing, time.GetUtcNow()),
                    aborted);
                lastTracing = state.TracingId;
            }

            if (state.Active > 0 && state.Active != last)
            {
                await NdjsonWriter.WriteAsync(response.Body, RevisionEvent(state.Active), aborted);
                last = state.Active;
            }

            var now = time.GetUtcNow();
            if (now >= end)
            {
                return;
            }

            if (now >= heartbeat)
            {
                // Sürekli doğrulama (MR-15): iptal edilen ya da serisi düşen Worker'a başka satır gitmez.
                if (await registry.AuthorizeAsync(certificate, aborted) is null)
                {
                    return;
                }

                await NdjsonWriter.WriteAsync(response.Body, HeartbeatEvent, aborted);
                heartbeat = now + SyncProtocol.HeartbeatInterval;
            }

            await WaitAsync(change, Min(heartbeat, end), wake.Token);
            if (wake.IsCancellationRequested)
            {
                return;
            }
        }
    }

    /// <summary>
    /// Uzun yoklama. Fark varsa hemen 200 ve fark olan her tür için bir satır (en çok üç; sıra <c>identity</c>,
    /// <c>tracing</c>, <c>revision</c>); yoksa sinyal, süre (30 sn) ya da kapanışa kadar bekler ve her uyanışta yeniden
    /// okur. Süre dolar ya da kapanış gelirse son okumada fark yoksa 204.
    /// </summary>
    internal async Task PollAsync(InternalRequest request)
    {
        var context = request.Http;
        var worker = WorkerOf(request);
        var query = context.Request.Query;
        if (!TryParseRevision(query[SinceKey], out var since)
            || !TryParseOptional(query[SyncProtocol.IdentitySinceKey], out var identitySince)
            || !TryParseOptional(query[SyncProtocol.TracingIdKey], out var tracingSince))
        {
            await SyncResponses.WriteErrorAsync(context, SyncErrorCodes.InvalidRequest);
            return;
        }

        var aborted = context.RequestAborted;
        var deadline = time.GetUtcNow() + SyncProtocol.PollTimeout;
        using var wake = CancellationTokenSource.CreateLinkedTokenSource(aborted, lifetime.ApplicationStopping);
        while (true)
        {
            var change = feed.GetChangeTask(worker.Environment);
            var state = await ReadStateAsync(worker.Environment, identitySince is not null, tracingSince is not null,
                aborted);
            var identityChanged = identitySince is { } known && state.Generation > 0 && state.Generation != known;
            var tracingChanged = tracingSince is { } knownTracing && state.TracingId != knownTracing;
            var revisionChanged = state.Active > 0 && state.Active != since;
            if (identityChanged || tracingChanged || revisionChanged)
            {
                var response = context.Response;
                response.StatusCode = StatusCodes.Status200OK;
                response.ContentType = SyncProtocol.NdjsonMediaType;
                response.Headers.CacheControl = SyncResponses.NoStore;
                if (identityChanged)
                {
                    await NdjsonWriter.WriteAsync(response.Body, IdentityEvent(state.Generation), aborted);
                }

                if (tracingChanged)
                {
                    await NdjsonWriter.WriteAsync(response.Body, TracingSessions.Event(state.Tracing, time.GetUtcNow()),
                        aborted);
                }

                if (revisionChanged)
                {
                    await NdjsonWriter.WriteAsync(response.Body, RevisionEvent(state.Active), aborted);
                }

                return;
            }

            var now = time.GetUtcNow();
            if (now >= deadline || wake.IsCancellationRequested)
            {
                break;
            }

            await WaitAsync(change, deadline, wake.Token);
            if (aborted.IsCancellationRequested)
            {
                return;
            }
        }

        context.Response.StatusCode = StatusCodes.Status204NoContent;
        context.Response.Headers.CacheControl = SyncResponses.NoStore;
    }

    /// <summary>
    /// Etkin revizyonun içeriği. Sıra: <c>rev</c> (400), Worker'ın ortamındaki etkin revizyon (404
    /// <c>revision_not_found</c>), bildirilen şema sürümü (409), <c>If-None-Match</c> (304), 200 gzip gövde.
    /// </summary>
    /// <remarks>
    /// Eski revizyonlar döndürülmüş secret'ları taşır (K-021); Worker yalnız bildirilen revizyonu çeker ve yarışta 404
    /// alırsa sonraki olayı bekler (MR-15 en az yetki). İçerik yeniden sıkıştırılmaz; okuma işlemi gövde yazılmadan
    /// kapanır.
    /// </remarks>
    internal async Task SnapshotAsync(InternalRequest request)
    {
        var context = request.Http;
        var worker = WorkerOf(request);
        if (!TryParseRevision(context.Request.Query[RevisionKey], out var revision))
        {
            await SyncResponses.WriteErrorAsync(context, SyncErrorCodes.InvalidRequest);
            return;
        }

        var aborted = context.RequestAborted;
        var etag = EntityTag(revision);
        var notModified = Matches(context.Request.Headers.IfNoneMatch, etag);
        int? schema = tracker.Get(worker.Environment, worker.WorkerId)?.Schema;
        RevisionRecord? record = null;
        string? error = null;
        await using (var read = await store.BeginAsync(StoreAccess.Read, aborted))
        {
            var active = await revisions.GetActiveAsync(read, worker.Environment, aborted);
            if (active == 0 || revision != active)
            {
                error = SyncErrorCodes.RevisionNotFound;
            }
            else
            {
                // Rapor yoksa bildirilen sürüm kayıt defterindekidir (kayıt ya da son yenileme).
                if (schema is null
                    && await read.GetDocumentAsync(DocumentKinds.Worker, worker.Environment, worker.WorkerId, aborted)
                        is { } stored)
                {
                    schema = WorkerDocument.Read(stored, logger).MaxSchemaVersion;
                }

                if (schema is null)
                {
                    error = SyncErrorCodes.WorkerUnknown;
                }
                else if (schema < SnapshotSerializer.CurrentSchemaVersion)
                {
                    error = SyncErrorCodes.SchemaVersionUnsupported;
                }
                else if (!notModified)
                {
                    record = await read.GetRevisionRecordAsync(worker.Environment, revision, aborted)
                        ?? throw new InvalidOperationException("The active revision record does not exist.");
                }
            }
        }

        if (error is not null)
        {
            // Yönlendiricinin denetiminden sonra iptal edilen Worker, yönlendiricideki gibi sayılan bir ret alır.
            if (string.Equals(error, SyncErrorCodes.WorkerUnknown, StringComparison.Ordinal))
            {
                rejections.Record(error, context.Connection.RemoteIpAddress,
                    SyncResponses.WorkerSubject(worker.Environment, worker.WorkerId));
            }

            await SyncResponses.WriteErrorAsync(context, error);
            return;
        }

        var response = context.Response;
        response.Headers.ETag = etag;
        if (record is null)
        {
            response.StatusCode = StatusCodes.Status304NotModified;
            response.Headers.CacheControl = SyncResponses.NoStore;
            return;
        }

        var body = codec.DecryptCompressed(worker.Environment, revision, record.Content);
        response.Headers.ContentEncoding = GzipEncoding;
        await SyncResponses.WriteAsync(context, StatusCodes.Status200OK, SyncResponses.JsonMediaType, body);
    }

    /// <summary>
    /// Rapor. Sıra: gövde (413, katı okuma 400), alan kuralları (400), izleyiciye yazma; 200 <c>{}</c>. Depoya yazmaz.
    /// </summary>
    internal async Task ReportAsync(InternalRequest request)
    {
        var context = request.Http;
        var worker = WorkerOf(request);
        if (await SyncResponses.ReadBodyAsync(context, request.Endpoint.MaxRequestBodyBytes, rejections) is not { } body)
        {
            return;
        }

        if (!SyncJson.TryReadStrict(body.Span, SyncJsonContext.Default.WorkerReport, out var report) || !IsValid(report))
        {
            await SyncResponses.WriteErrorAsync(context, SyncErrorCodes.InvalidRequest);
            return;
        }

        tracker.Record(worker.Environment, worker.WorkerId, report, time.GetUtcNow(),
            SyncResponses.Address(context.Connection.RemoteIpAddress));
        await SyncResponses.WriteAsync(context, StatusCodes.Status200OK, SyncResponses.JsonMediaType, EmptyObject);
    }

    /// <summary>Şimdiye kadar kurulan beklemelerin (zamanlayıcıların) sayısı. Yalnız testler.</summary>
    internal long Waits => Interlocked.Read(ref _waits);

    /// <summary><see cref="Waits"/> en az <paramref name="count"/> olunca tamamlanır. Yalnız testler.</summary>
    internal async Task WaitForWaitsAsync(long count, CancellationToken ct)
    {
        while (true)
        {
            // Sinyal sayaçtan önce alınır: denetimden sonra kurulan bekleme bu sinyali tamamlar ve kaçırılmaz.
            var signal = Volatile.Read(ref _waited);
            if (Waits >= count)
            {
                return;
            }

            await signal.Task.WaitAsync(ct);
        }
    }

    /// <summary>
    /// Revizyon sorgu parametresi: tam olarak bir değer, 0..<see cref="long.MaxValue"/> ondalık tam sayı; işaret,
    /// boşluk ve ayırıcı kabul edilmez.
    /// </summary>
    internal static bool TryParseRevision(StringValues values, out long revision)
    {
        revision = 0;
        return values.Count == 1
            && long.TryParse(values[0], NumberStyles.None, CultureInfo.InvariantCulture, out revision);
    }

    /// <summary>
    /// İsteğe bağlı parametre (<c>identity_since</c>, <c>tracing_id</c>): parametre yoksa true ve null (o türün satırı
    /// yazılmaz); varsa <see cref="TryParseRevision"/> kuralı.
    /// </summary>
    internal static bool TryParseOptional(StringValues values, out long? value)
    {
        value = null;
        if (values.Count == 0)
        {
            return true;
        }

        if (!TryParseRevision(values, out var parsed))
        {
            return false;
        }

        value = parsed;
        return true;
    }

    /// <summary>
    /// Rapor alan kuralları: <c>max_schema_version</c> ≥ 1, revizyonlar ≥ 0, <c>rejected_code</c> verilmişse 1–64
    /// karakter <c>[a-z0-9_]</c>; kimlik nesilleri verilmişse ≥ 1, <c>rejected_identity_code</c> verilmişse
    /// <c>rejected_code</c>'un kuralı.
    /// </summary>
    internal static bool IsValid(WorkerReport report) =>
        report.MaxSchemaVersion >= 1
        && report.AppliedRevision is null or >= 0
        && report.RejectedRevision is null or >= 0
        && (report.RejectedCode is null || IsRejectedCode(report.RejectedCode))
        && report.AppliedIdentityGeneration is null or >= 1
        && report.RejectedIdentityGeneration is null or >= 1
        && (report.RejectedIdentityCode is null || IsRejectedCode(report.RejectedIdentityCode));

    /// <summary>Snapshot'ın ETag'i: <c>"&lt;rev&gt;"</c>.</summary>
    internal static string EntityTag(long revision) =>
        "\"" + revision.ToString(CultureInfo.InvariantCulture) + "\"";

    /// <summary>
    /// <c>If-None-Match</c> değeri ETag'le zayıf karşılaştırmada eşleşiyorsa ya da <c>*</c> ise true (RFC 9110
    /// §13.1.2). Okunamayan başlık eşleşmez.
    /// </summary>
    internal static bool Matches(StringValues ifNoneMatch, string etag)
    {
        if (ifNoneMatch.Count == 0 || !EntityTagHeaderValue.TryParseList(ifNoneMatch, out var tags))
        {
            return false;
        }

        var current = new EntityTagHeaderValue(etag);
        foreach (var tag in tags)
        {
            if (tag.Equals(EntityTagHeaderValue.Any) || tag.Compare(current, useStrongComparison: false))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsRejectedCode(string code)
    {
        if (code.Length is < 1 or > MaxRejectedCodeLength)
        {
            return false;
        }

        foreach (var c in code)
        {
            if (c is not ((>= 'a' and <= 'z') or (>= '0' and <= '9') or '_'))
            {
                return false;
            }
        }

        return true;
    }

    // Etkin revizyon, kimlik nesli ve izleme oturumu aynı okuma işlemindedir; nesil yalnız istek identity_since, oturum
    // yalnız tracing_id taşıyorsa okunur (yoksa 0 ve null).
    private async Task<SyncState> ReadStateAsync(string environment, bool identity, bool tracing, CancellationToken ct)
    {
        await using var read = await store.BeginAsync(StoreAccess.Read, ct);
        var active = await revisions.GetActiveAsync(read, environment, ct);
        var generation = identity ? await IdentityGenerations.ReadAsync(read, environment, ct) : 0;
        var session = tracing ? await TracingSessions.ReadAsync(read, environment, logger, ct) : null;
        return new SyncState(active, generation, session);
    }

    // Sinyal, süre ve iptal üçü de normal uyanıştır; hangisi olduğuna çağıran saate ve belirteçlere bakarak karar verir.
    // Süre, zamanlayıcı kurulmadan hemen önce mutlak andan hesaplanır; an geçtiyse beklenmez.
    private Task WaitAsync(Task change, DateTimeOffset until, CancellationToken ct)
    {
        var timeout = until - time.GetUtcNow();
        if (timeout <= TimeSpan.Zero)
        {
            return Task.CompletedTask;
        }

        var wait = AwaitQuietly(change.WaitAsync(timeout, time, ct));
        Interlocked.Increment(ref _waits);
        Interlocked.Exchange(ref _waited, NewSignal()).TrySetResult();
        return wait;
    }

    private static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private static async Task AwaitQuietly(Task task) =>
        await task.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);

    private static SyncEvent RevisionEvent(long revision) => new() { Type = SyncEventTypes.Revision, Revision = revision };

    private static SyncEvent IdentityEvent(long generation) =>
        new() { Type = SyncEventTypes.Identity, Generation = generation };

    private static DateTimeOffset Min(DateTimeOffset a, DateTimeOffset b) => a <= b ? a : b;

    private static WorkerIdentity WorkerOf(InternalRequest request) =>
        request.Worker ?? throw new InvalidOperationException("The sync endpoints require a worker.");

    // Bir okumanın sonucu: etkin revizyon, kimlik nesli (okunmadıysa 0) ve izleme oturumu (okunmadıysa ya da yoksa null).
    private readonly record struct SyncState(long Active, long Generation, TracingDocument? Tracing)
    {
        public long TracingId => TracingSessions.IdOf(Tracing);
    }
}
