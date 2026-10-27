using AiConvertor.Core.Sync;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.ControlPlane.Sync;

/// <summary>
/// <c>POST /internal/sync/v1/counters</c> (docs/senkron-protokolu.md "<c>POST counters</c>", K-024): Worker'ın sayaç
/// gönderimini <see cref="CounterMerger"/>'a verir ve commit edilmiş onayı döndürür. Ortam ve Worker, yönlendiricinin
/// doğruladığı sertifikadandır; gövdede ortam yoktur (MR-4).
/// </summary>
internal sealed class CounterEndpoint(CounterMerger merger, SyncRejections rejections, TimeProvider time)
{
    /// <summary>Uç: Worker sertifikası ister; gövde sınırı 1 MiB (<see cref="SyncProtocol.MaxCounterBodyBytes"/>).</summary>
    public InternalEndpoint Endpoint => new(HttpMethods.Post, SyncProtocol.CountersPath, RequiresWorker: true,
        HandleAsync, MaxRequestBodyBytes: SyncProtocol.MaxCounterBodyBytes);

    /// <summary>
    /// Sıra: aralık, aynı Worker'ın işlenen başka isteği ve önceki gönderimin tamamlanması (429, gövde okunmaz), gövde
    /// sınırı (413), katı okuma ve <see cref="CounterReportRules.IsValid"/> (400, hiçbir şey yazılmaz), birleştirme
    /// (yazılamazsa, CP kapanıyorsa, kuyruk doluysa ya da Worker yazımdan önce iptal edildiyse 500); 200
    /// <see cref="CounterAck"/>.
    /// </summary>
    internal async Task HandleAsync(InternalRequest request)
    {
        var context = request.Http;
        var worker = request.Worker
            ?? throw new InvalidOperationException("The counters endpoint requires a worker.");

        // Erken, işlenen başka isteği olan ya da önceki gönderimi henüz yazılmamış Worker'ın gönderimi ne okunur ne
        // yazılır; ret sayılır ve Worker gönderimi sonraki turda yineler. Retry-After yazılmaz (DZ-04): Worker'ın tur
        // aralığı sabittir.
        if (!merger.TryReserve(worker.Environment, worker.WorkerId, time.GetUtcNow()))
        {
            rejections.Record(SyncErrorCodes.TooManyRequests, context.Connection.RemoteIpAddress,
                SyncResponses.WorkerSubject(worker.Environment, worker.WorkerId));
            await SyncResponses.WriteErrorAsync(context, SyncErrorCodes.TooManyRequests);
            return;
        }

        // İşaret gövde okunmadan kurulmuştur ve her yolda (onay, 400, 413, 500, iptal, istisna) burada kalkar. Böylece
        // ele geçirilmiş bir Worker CP'de en çok bir gövde tamponu tutar (MR-15, K-023). DZ-11 kararı: işaret yanıt
        // yazımı bitince kalkar; yavaş okuyan Worker yalnız kendi sonraki isteğinde 429 alır ve süreyi Kestrel'in en düşük
        // yanıt hızı sınırlar.
        try
        {
            var body = await SyncResponses.ReadBodyAsync(context, request.Endpoint.MaxRequestBodyBytes, rejections);
            if (body is null)
            {
                return;
            }

            if (!SyncJson.TryReadStrict(body.Value.Span, SyncJsonContext.Default.CounterReport,
                    SyncProtocol.MaxCounterBodyBytes, out var report)
                || !CounterReportRules.IsValid(report))
            {
                await SyncResponses.WriteErrorAsync(context, SyncErrorCodes.InvalidRequest);
                return;
            }

            // Null: yazım başarısız, kapanış, kuyruk dolu ya da Worker yazımdan önce iptal edildi. Log ve sayaç
            // birleştiricidedir; Worker gönderimi korur ve yineler.
            var ack = await merger.MergeAsync(worker.Environment, worker.WorkerId, report, context.RequestAborted);
            if (ack is null)
            {
                await SyncResponses.WriteErrorAsync(context, SyncErrorCodes.InternalError);
                return;
            }

            await SyncResponses.WriteJsonAsync(context, StatusCodes.Status200OK, ack, SyncJsonContext.Default.CounterAck);
        }
        finally
        {
            merger.Release(worker.Environment, worker.WorkerId);
        }
    }
}
