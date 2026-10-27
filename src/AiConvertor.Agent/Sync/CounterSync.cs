using AiConvertor.Agent.Channel;
using AiConvertor.Agent.Identity;
using AiConvertor.Core.Sync;

namespace AiConvertor.Agent.Sync;

/// <summary>
/// Sayaç turu döngüsü (K-024; docs/senkron-protokolu.md "Ajan: senkron döngüsü" → "Sayaç turu"). Rapor döngüsünden
/// bağımsızdır ve anlık rapor onu tetiklemez: oturum başında bir tur, sonra her turdan
/// <see cref="SyncProtocol.CounterExchangeInterval"/> (5 sn, TimeProvider) sonra yeni bir tur yapılır. Tur portun
/// hazırladığı gönderimi <c>POST counters</c> ile gönderir; 200 yanıtının <see cref="CounterAck"/>'i gevşek ve en çok
/// <see cref="SyncProtocol.MaxCounterBodyBytes"/> bayt okunur. Sonuç: 200 → onay (<see cref="ICounterExchange.Complete"/>),
/// 400 <c>invalid_request</c> ya da 413 <c>payload_too_large</c> → atma (<see cref="ICounterExchange.Reject"/>), kimlik
/// yanıtı → durma. Diğer her sonuçta (okunamayan ya da sınırı aşan 200, 429, 404, 5xx, kodsuz 413 ve
/// <c>invalid_request</c> dışı kodlu 400, taşıma hatası) port çağrılmaz; gönderim uçuşta kalır ve sonraki turda aynı
/// epoch ve seq'le yeniden gider.
/// </summary>
/// <remarks>
/// Her tur, boş ve hatalı turlar dahil, <c>aiconvertor.agent.counters.rounds</c>'u sonucuyla bir artırır. Artış port
/// çağrısından sonradır: artışı gören, onayı ya da atmayı uygulanmış görür (testlerin eşitleme noktası).
/// </remarks>
internal sealed class CounterSync(
    ControlPlaneChannel channel, ICounterExchange exchange, string environment, AgentMetrics metrics,
    TimeProvider timeProvider)
{
    internal const string Idle = "idle";
    internal const string Sent = "sent";
    internal const string Rejected = "rejected";
    internal const string Failed = "failed";

    /// <summary>Sayaç döngüsü; kimlik yanıtında durma nedenini döndürür, başka biçimde bitmez.</summary>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal async Task<RenewalStop> RunAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            if (await RoundAsync(cancellationToken).ConfigureAwait(false) is { Stop: { } stop })
            {
                return stop;
            }

            await Backoff.WaitAsync(SyncProtocol.CounterExchangeInterval, timeProvider, cancellationToken)
                .ConfigureAwait(false);
        }
    }

    /// <summary>Tek tur; sonucu sayar. İptal dışında istisna fırlatmaz.</summary>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal async Task<CounterRound> RoundAsync(CancellationToken cancellationToken)
    {
        var round = await ExchangeAsync(cancellationToken).ConfigureAwait(false);
        metrics.CounterRoundCompleted(round.Result);
        return round;
    }

    private async Task<CounterRound> ExchangeAsync(CancellationToken cancellationToken)
    {
        if (exchange.PrepareReport(environment, SyncProtocol.MaxCounterEntriesPerReport) is not { } report)
        {
            return new CounterRound(Idle);
        }

        ChannelResponse<CounterAck> response;
        try
        {
            response = await channel.PostAsync(SyncProtocol.CountersPath, report, SyncJsonContext.Default.CounterReport,
                SyncJsonContext.Client.CounterAck, cancellationToken, maxResponseBytes: SyncProtocol.MaxCounterBodyBytes)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ControlPlaneChannel.IsTransport(ex, cancellationToken))
        {
            // Yanıtı kaybolan gönderim CP'de uygulanmış olabilir; aynı seq'le yeniden gönderim çift sayılmaz.
            return new CounterRound(Failed);
        }

        if (response.Value is { } ack)
        {
            exchange.Complete(ack);
            return new CounterRound(Sent);
        }

        if (response is { StatusCode: 400, ErrorCode: SyncErrorCodes.InvalidRequest }
            or { StatusCode: 413, ErrorCode: SyncErrorCodes.PayloadTooLarge })
        {
            exchange.Reject();
            return new CounterRound(Rejected);
        }

        // Eski CP'nin 404'ü de buradadır: gönderim korunur, Gateway 15 sn sonra alarm üretir (K-024 uyumluluk kuralı).
        return new CounterRound(Failed, SyncClient.StopFor(response.StatusCode, response.ErrorCode));
    }
}

/// <summary>Bir sayaç turunun sonucu (metrik etiketi) ve kimlik yanıtındaysa durma nedeni.</summary>
internal readonly record struct CounterRound(string Result, RenewalStop? Stop = null);
