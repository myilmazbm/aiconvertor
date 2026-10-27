using AiConvertor.Agent.Channel;
using AiConvertor.Agent.Identity;
using AiConvertor.Core.Sync;

namespace AiConvertor.Agent.Sync;

/// <summary>
/// Rapor döngüsü (docs/senkron-protokolu.md "Ajan: senkron döngüsü"): oturum başında, son rapordan
/// <see cref="SyncProtocol.ReportInterval"/> (5 sn, TimeProvider) sonra ve her Applied ya da Rejected'tan hemen sonra
/// (<see cref="ReportNow"/>) <c>POST report</c> gönderir. Rapor CP için kalp atışıdır; anlık rapor dağıtım sonucunu
/// (FR-12.5) ve yayılma görünürlüğünü (MR-13) kısaltır. Rapor hatası döngüyü ve senkronu durdurmaz; yalnız kimlik
/// yanıtı (403 <c>worker_unknown</c>, 401 <c>client_certificate_expired</c>) durdurur.
/// </summary>
internal sealed class Reporter(ControlPlaneChannel channel, Func<WorkerReport> build, TimeProvider timeProvider)
{
    private TaskCompletionSource _wake = NewSignal();
    private int _pending;

    /// <summary>Bekleyen aralığı beklemeden bir rapor ister; gönderim sürerken gelen istek ondan sonra gönderilir.</summary>
    internal void ReportNow()
    {
        Volatile.Write(ref _pending, 1);
        Interlocked.Exchange(ref _wake, NewSignal()).TrySetResult();
    }

    /// <summary>Rapor döngüsü; kimlik yanıtında durma nedenini döndürür, başka biçimde bitmez.</summary>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal async Task<RenewalStop> RunAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            // Bayrak gönderimden önce temizlenir: gönderim sürerken istenen rapor bir sonraki turda gider.
            Volatile.Write(ref _pending, 0);
            if (await SendAsync(cancellationToken).ConfigureAwait(false) is { } stop)
            {
                return stop;
            }

            // Sinyal bayraktan önce alınır; denetimden sonra gelen istek bu sinyali tamamlar ve kaçırılmaz.
            var wake = Volatile.Read(ref _wake).Task;
            if (Volatile.Read(ref _pending) == 0)
            {
                await Backoff.WaitAsync(SyncProtocol.ReportInterval, timeProvider, cancellationToken, wake)
                    .ConfigureAwait(false);
            }
        }
    }

    /// <summary>Tek rapor; iptal dışında istisna fırlatmaz.</summary>
    internal async Task<RenewalStop?> SendAsync(CancellationToken cancellationToken)
    {
        try
        {
            var response = await channel.PostAsync(SyncProtocol.ReportPath, build(), SyncJsonContext.Default.WorkerReport,
                cancellationToken).ConfigureAwait(false);
            return SyncClient.StopFor(response.StatusCode, response.ErrorCode);
        }
        catch (Exception ex) when (ControlPlaneChannel.IsTransport(ex, cancellationToken))
        {
            // Rapor kaybolur; sonraki rapor güncel durumu taşır.
            return null;
        }
    }

    private static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);
}
