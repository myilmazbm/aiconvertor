using System.Buffers;
using System.Text.Json;
using AiConvertor.Agent.Channel;
using AiConvertor.Agent.Identity;
using AiConvertor.Core.Sync;

namespace AiConvertor.Agent.Sync;

/// <summary>
/// Trafik logu gönderim döngüsü (K-036 (b); docs/senkron-protokolu.md "Ajan: log gönderimi"). Kayıtları
/// <see cref="ITrafficLogSource"/>'tan alır ve <c>POST /internal/logs/v1/batch</c> ile gönderir. Uçuşta en çok bir batch
/// vardır; geçici hatada aynı gövde bayt eşit olarak yeniden gider (en az bir kez teslim). Döngü yalnız iptal ya da kimlik
/// yanıtıyla biter.
/// </summary>
/// <remarks>
/// <para>
/// Tur: uçuşta batch yoksa liste en çok <see cref="SyncProtocol.MaxLogRecordsPerBatch"/> kayda tamamlanır (liste turlar
/// arasında yeniden kullanılır) ve gövde kayıt kayıt yazılır; gövde <see cref="SyncProtocol.MaxLogBatchBodyBytes"/>'ı
/// aşmaz, sığmayan kayıtlar listede sonraki tura kalır. Kaynak boşsa istek gönderilmez (<c>idle</c>). 204 →
/// <c>sent</c>; 400 <c>invalid_request</c> ve 413 <c>payload_too_large</c> → batch atılır (<c>rejected</c>); öteki
/// yanıtlar ve taşıma hatası → <c>failed</c>, batch uçuşta kalır.
/// </para>
/// <para>
/// Bekleme: tam batch (500 kayıt ya da gövde sınırı) 204 alınca sonraki tur beklemeden başlar; eksik batch, <c>idle</c>
/// ve ret sonrası <see cref="SyncProtocol.LogSendInterval"/>; başarısız turdan sonra <see cref="Backoff.Delay(int, double)"/>
/// (1 sn'den 30 sn'ye, ±%20). 204 hata sayacını sıfırlar. Döngü yeniden başlatılsa da (K-026) ve trafik dönemi değişse de
/// uçuştaki batch ve bekleyen kayıtlar bu nesnede korunur. İş parçacığı güvenli değildir: tek döngü çalışır.
/// </para>
/// </remarks>
internal sealed class LogSender
{
    internal const string Idle = "idle";
    internal const string Sent = "sent";
    internal const string Rejected = "rejected";
    internal const string Failed = "failed";

    private readonly ITrafficLogSource _source;
    private readonly AgentMetrics _metrics;
    private readonly TimeProvider _timeProvider;
    private readonly int _maxBodyBytes;
    private readonly List<TrafficLogMessage> _records = new(SyncProtocol.MaxLogRecordsPerBatch);
    private readonly ArrayBufferWriter<byte> _body = new();
    private readonly ArrayBufferWriter<byte> _record = new();
    private Utf8JsonWriter? _writer;
    private bool _opened;
    private int _inFlight;
    private bool _full;
    private int _failures;

    /// <param name="source">Kayıt kaynağı (Gateway uygular).</param>
    /// <param name="metrics">Tur ve kayıt sayaçları.</param>
    /// <param name="timeProvider">Beklemelerin saati.</param>
    /// <param name="maxBodyBytes">Gövde sınırı; üründe <see cref="SyncProtocol.MaxLogBatchBodyBytes"/>, testler küçültür.</param>
    internal LogSender(
        ITrafficLogSource source, AgentMetrics metrics, TimeProvider timeProvider,
        int maxBodyBytes = SyncProtocol.MaxLogBatchBodyBytes)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBodyBytes);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(maxBodyBytes, SyncProtocol.MaxLogBatchBodyBytes);
        _source = source;
        _metrics = metrics;
        _timeProvider = timeProvider;
        _maxBodyBytes = maxBodyBytes;
    }

    /// <summary>
    /// Geri çekilmenin sapma örneği, [0, 1) (iç kanca): testler sabitler. Varsayılanı <see cref="Random.Shared"/>'dır.
    /// </summary>
    internal Func<double> BackoffSample { get; set; } = Random.Shared.NextDouble;

    /// <summary>
    /// Gönderim döngüsü; ilk çalışmada kaynağı açar. Kimlik yanıtında durma nedenini döndürür, başka biçimde bitmez.
    /// Kaynağın ya da yazımın beklenmeyen istisnası dışarı taşınır (döngü hatası, K-026).
    /// </summary>
    /// <param name="channel">Trafik döneminin kanalı.</param>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal async Task<RenewalStop> RunAsync(ControlPlaneChannel channel, CancellationToken cancellationToken)
    {
        if (!_opened)
        {
            // Kaynak ancak gönderen varken kayıt biriktirir; açma bir kezdir (ikinci çağrı etkisizdir).
            _source.Open();
            _opened = true;
        }

        while (true)
        {
            var round = await RoundAsync(channel, cancellationToken).ConfigureAwait(false);
            if (round.Stop is { } stop)
            {
                return stop;
            }

            var wait = SyncProtocol.LogSendInterval;
            if (string.Equals(round.Result, Sent, StringComparison.Ordinal))
            {
                _failures = 0;
                wait = round.Full ? TimeSpan.Zero : wait;
            }
            else if (string.Equals(round.Result, Failed, StringComparison.Ordinal))
            {
                // Log deposu kapalıyken Worker'lar sıcak döngüyle gövde göndermesin (K-036 (b)).
                wait = Backoff.Delay(++_failures, BackoffSample());
            }

            if (wait > TimeSpan.Zero)
            {
                await Backoff.WaitAsync(wait, _timeProvider, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                cancellationToken.ThrowIfCancellationRequested();
            }
        }
    }

    /// <summary>
    /// Tek tur; sonucu sayar. Kayıt sayacı tur sayacından önce artar: turu gören, kayıtları sayılmış görür.
    /// </summary>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal async Task<LogRound> RoundAsync(ControlPlaneChannel channel, CancellationToken cancellationToken)
    {
        var round = await SendAsync(channel, cancellationToken).ConfigureAwait(false);
        if (round.Records > 0)
        {
            _metrics.LogRecordsCompleted(round.Result, round.Records);
        }

        _metrics.LogRoundCompleted(round.Result);
        return round;
    }

    private async Task<LogRound> SendAsync(ControlPlaneChannel channel, CancellationToken cancellationToken)
    {
        if (_inFlight == 0 && !Prepare())
        {
            return new LogRound(Idle);
        }

        ChannelStatus response;
        try
        {
            response = await channel.PostBytesAsync(SyncProtocol.LogsBatchPath, _body.WrittenMemory, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ControlPlaneChannel.IsTransport(ex, cancellationToken))
        {
            // Yanıtı kaybolan batch CP'de yazılmış olabilir; yeniden gönderim çift kayıt üretebilir (kabul edilen risk).
            return new LogRound(Failed);
        }

        var count = _inFlight;
        if (response.StatusCode == 204)
        {
            var full = _full;
            Release();
            return new LogRound(Sent, count, full);
        }

        if (response is { StatusCode: 400, ErrorCode: SyncErrorCodes.InvalidRequest }
            or { StatusCode: 413, ErrorCode: SyncErrorCodes.PayloadTooLarge })
        {
            Release();
            return new LogRound(Rejected, count);
        }

        return new LogRound(Failed, Stop: SyncClient.StopFor(response.StatusCode, response.ErrorCode));
    }

    // Uçuşta batch yokken listeyi kaynaktan tamamlar ve gövdeyi yazar; sığmayan kayıtlar listede kalır. Gönderilecek kayıt
    // yoksa false. Tek başına sınırı aşan kayıt (kayıt kuralının sınırlarıyla oluşamaz) gönderilemez: atılır ve sayılır.
    private bool Prepare()
    {
        if (_records.Count < SyncProtocol.MaxLogRecordsPerBatch)
        {
            _source.Take(_records, SyncProtocol.MaxLogRecordsPerBatch - _records.Count);
        }

        _body.ResetWrittenCount();
        _body.Write("{\"records\":["u8);
        var count = 0;
        var dropped = 0;
        while (count < _records.Count)
        {
            var record = Serialize(_records[count]);
            if (_body.WrittenCount + (count > 0 ? 1 : 0) + record.Length + 2 <= _maxBodyBytes)
            {
                if (count > 0)
                {
                    _body.Write(","u8);
                }

                _body.Write(record);
                count++;
            }
            else if (count == 0)
            {
                _records.RemoveAt(0);
                dropped++;
            }
            else
            {
                break;
            }
        }

        if (dropped > 0)
        {
            _metrics.LogRecordsCompleted(Rejected, dropped);
        }

        if (count == 0)
        {
            _body.ResetWrittenCount();
            return false;
        }

        _body.Write("]}"u8);
        _full = count == SyncProtocol.MaxLogRecordsPerBatch || count < _records.Count;
        _records.RemoveRange(0, count);
        _inFlight = count;
        return true;
    }

    // Kaydın JSON'u yeniden kullanılan tamponda; sonraki çağrıya dek geçerlidir.
    private ReadOnlySpan<byte> Serialize(TrafficLogMessage record)
    {
        _record.ResetWrittenCount();
        if (_writer is null)
        {
            _writer = new Utf8JsonWriter(_record);
        }
        else
        {
            _writer.Reset(_record);
        }

        JsonSerializer.Serialize(_writer, record, SyncJsonContext.Default.TrafficLogMessage);
        _writer.Flush();
        return _record.WrittenSpan;
    }

    private void Release()
    {
        _inFlight = 0;
        _full = false;
        _body.ResetWrittenCount();
    }
}

/// <summary>
/// Bir log turunun sonucu (metrik etiketi), batch'in kayıt sayısı (<c>sent</c> ve <c>rejected</c>), batch'in tam olup
/// olmadığı (500 kayıt ya da gövde sınırı) ve kimlik yanıtındaysa durma nedeni.
/// </summary>
internal readonly record struct LogRound(string Result, int Records = 0, bool Full = false, RenewalStop? Stop = null);
