using AiConvertor.Analytics.Logs;
using AiConvertor.ControlPlane.Sync;
using AiConvertor.Core.Sync;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.ControlPlane.Logs;

/// <summary>
/// <c>POST /internal/logs/v1/batch</c> (docs/senkron-protokolu.md "Log gönderimi", K-036 (b)): Worker'ın trafik logu
/// batch'ini <see cref="TrafficLogIngest"/>'e verir. Alım kuralları Analytics'tedir (K-036 (h)); bu uç kimliği, tavanları,
/// gövde sınırını ve HTTP eşlemesini yapar. Ortam ve Worker, yönlendiricinin doğruladığı sertifikadandır (MR-4).
/// </summary>
/// <remarks>
/// Tavanlar bellek ve iş parçacığı içindir: ele geçirilmiş Worker'lar topluca en çok <see cref="MaxConcurrentRequests"/>
/// gövde tamponu tutar (K-024 küresel tavan emsali); bir Worker en çok bir tane. Uçuş işaretleri gövde okunmadan
/// kurulur ve her yolda (204, 400, 413, 503, iptal, istisna) kalkar.
/// </remarks>
internal sealed class LogIngestEndpoint(TrafficLogIngest ingest, SyncRejections rejections)
{
    /// <summary>Alım ucunda aynı anda işlenen en çok istek (K-036 (b)).</summary>
    internal const int MaxConcurrentRequests = 16;

    // Uçuştaki (ortam, Worker) çiftleri; en çok MaxConcurrentRequests öğe tutar.
    private readonly HashSet<(string Environment, string WorkerId)> _inFlight = [];
    private readonly Lock _gate = new();
    private int _active;

    /// <summary>Uç: Worker sertifikası ister; gövde sınırı 1 MiB (<see cref="SyncProtocol.MaxLogBatchBodyBytes"/>).</summary>
    public InternalEndpoint Endpoint => new(HttpMethods.Post, SyncProtocol.LogsBatchPath, RequiresWorker: true,
        HandleAsync, MaxRequestBodyBytes: SyncProtocol.MaxLogBatchBodyBytes);

    /// <summary>Uçuştaki istek sayısı (testlerin eşitleme noktası).</summary>
    internal int Active => Volatile.Read(ref _active);

    /// <summary>
    /// Sıra: küresel uçuş tavanı ve aynı (ortam, Worker)'ın uçuştaki isteği (429, gövde okunmaz), gövde sınırı (413),
    /// katı okuma ve yapısal kural (400, hiçbir şey yazılmaz), depo (503 <c>log_store_unavailable</c>); 204. Her ret
    /// <see cref="SyncRejections"/> ile sayılır.
    /// </summary>
    internal async Task HandleAsync(InternalRequest request)
    {
        var context = request.Http;
        var worker = request.Worker
            ?? throw new InvalidOperationException("The log batch endpoint requires a worker.");

        // Retry-After yazılmaz: Agent ret sonrası kendi geri çekilmesini uygular (K-036 (b)).
        if (Interlocked.Increment(ref _active) > MaxConcurrentRequests)
        {
            Interlocked.Decrement(ref _active);
            await RejectAsync(context, SyncErrorCodes.TooManyRequests, worker);
            return;
        }

        try
        {
            var key = (worker.Environment, worker.WorkerId);
            bool added;
            lock (_gate)
            {
                added = _inFlight.Add(key);
            }

            if (!added)
            {
                await RejectAsync(context, SyncErrorCodes.TooManyRequests, worker);
                return;
            }

            try
            {
                await ProcessAsync(context, request.Endpoint.MaxRequestBodyBytes, worker);
            }
            finally
            {
                lock (_gate)
                {
                    _inFlight.Remove(key);
                }
            }
        }
        finally
        {
            Interlocked.Decrement(ref _active);
        }
    }

    private async Task ProcessAsync(HttpContext context, int maxBytes, WorkerIdentity worker)
    {
        var body = await SyncResponses.ReadBodyAsync(context, maxBytes, rejections);
        if (body is null)
        {
            return;
        }

        if (!SyncJson.TryReadStrict(body.Value.Span, SyncJsonContext.Default.TrafficLogBatch,
                SyncProtocol.MaxLogBatchBodyBytes, out var batch))
        {
            await RejectAsync(context, SyncErrorCodes.InvalidRequest, worker);
            return;
        }

        LogIngestOutcome outcome;
        try
        {
            outcome = await ingest.IngestAsync(worker.Environment, worker.WorkerId, batch, context.RequestAborted);
        }
        catch (LogStoreUnavailableException)
        {
            // Nedenler (açılamadı, dolu, meşgul) Agent için aynıdır: batch geri çekilerek yeniden gönderilir (MR-8).
            await RejectAsync(context, SyncErrorCodes.LogStoreUnavailable, worker);
            return;
        }

        if (outcome == LogIngestOutcome.InvalidBatch)
        {
            await RejectAsync(context, SyncErrorCodes.InvalidRequest, worker);
            return;
        }

        context.Response.StatusCode = StatusCodes.Status204NoContent;
        context.Response.Headers.CacheControl = SyncResponses.NoStore;
    }

    private Task RejectAsync(HttpContext context, string code, WorkerIdentity worker)
    {
        rejections.Record(code, context.Connection.RemoteIpAddress,
            SyncResponses.WorkerSubject(worker.Environment, worker.WorkerId));
        return SyncResponses.WriteErrorAsync(context, code);
    }
}
