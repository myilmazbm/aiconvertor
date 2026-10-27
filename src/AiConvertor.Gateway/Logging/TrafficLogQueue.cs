using System.Net;
using System.Threading.Channels;
using AiConvertor.Core.Sync;

namespace AiConvertor.Gateway.Logging;

/// <summary>
/// Gateway'in trafik logu kuyruğu ve <see cref="ITrafficLogSource"/> portu (K-036 (a); docs/gozlemlenebilirlik.md
/// "Trafik logu"). İstek yolu kaydı sınırlı kanala beklemeden yazar; kanal doluysa kayıt düşer ve
/// <c>aiconvertor.gateway.logs.dropped{reason="queue_full"}</c> artar. Kuyruk <see cref="Open"/>'a dek kayıt almaz:
/// Agent'sız bağımsız gateway'de istek yolunda ek iş yoktur. DI tekilidir.
/// </summary>
/// <remarks>
/// Kanal değer tipi taşır ve iç dizisi ısındıktan sonra yazım ayırma yapmaz. Dönüşüm <see cref="Take"/>'tedir. Çıktının
/// her kaydı <see cref="TrafficLogRules.IsValidRecord"/>'dan geçer: kurala uymayan kayıt (ör. backend'in 600–999
/// durum kodu) atlanır ve aynı sayaçla <c>reason="invalid"</c> etiketiyle sayılır.
/// </remarks>
internal sealed class TrafficLogQueue : ITrafficLogSource
{
    private readonly Channel<TrafficLogEntry> _channel;
    private readonly TimeProvider _time;
    private readonly GatewayMetrics _metrics;

    // Kanal tek okuyuculu kurulur; port iş parçacığı güvenli olduğu için okumalar sıralanır. Agent tek döngüyle
    // okur ve kilit çekişmesizdir.
    private readonly Lock _takeLock = new();
    private volatile bool _open;

    /// <exception cref="ArgumentOutOfRangeException">
    /// <see cref="TrafficLogOptions.QueueCapacity"/> 1..1 000 000 dışında.
    /// </exception>
    public TrafficLogQueue(TrafficLogOptions options, TimeProvider time, GatewayMetrics metrics)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(metrics);
        ArgumentOutOfRangeException.ThrowIfLessThan(options.QueueCapacity, TrafficLogOptions.MinQueueCapacity);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(options.QueueCapacity, TrafficLogOptions.MaxQueueCapacity);

        // Wait kipinde TryWrite dolu kanalda false döner ve beklemez; kayıt çağıranda düşer ve sayılır. Drop* kipleri
        // ya yazılan ya da eski bir kaydı sessizce atardı.
        _channel = Channel.CreateBounded<TrafficLogEntry>(new BoundedChannelOptions(options.QueueCapacity)
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true,
        });
        _time = time;
        _metrics = metrics;
        _metrics.CreateLogsQueued(() => _channel.Reader.Count);
    }

    /// <summary>Kuyruk kayıt alıyor mu; istek yolu kaydı kurmadan önce okur.</summary>
    public bool IsOpen => _open;

    /// <inheritdoc/>
    public void Open() => _open = true;

    /// <summary>
    /// Kaydı beklemeden yazar. Kuyruk kapalıysa hiçbir şey yapmaz; doluysa kayıt düşer ve düşürülen sayacı artar.
    /// İstisna fırlatmaz.
    /// </summary>
    public void TryWrite(in TrafficLogEntry entry)
    {
        if (!_open)
        {
            return;
        }

        if (!_channel.Writer.TryWrite(entry))
        {
            _metrics.LogRecordDropped(LogDropReason.QueueFull);
        }
    }

    /// <inheritdoc/>
    public int Take(List<TrafficLogMessage> destination, int maxRecords)
    {
        ArgumentNullException.ThrowIfNull(destination);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxRecords, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(maxRecords, SyncProtocol.MaxLogRecordsPerBatch);

        var added = 0;
        lock (_takeLock)
        {
            while (added < maxRecords && _channel.Reader.TryRead(out var entry))
            {
                var message = ToMessage(entry);
                if (TrafficLogRules.IsValidRecord(message))
                {
                    destination.Add(message);
                    added++;
                }
                else
                {
                    _metrics.LogRecordDropped(LogDropReason.Invalid);
                }
            }
        }

        return added;
    }

    private TrafficLogMessage ToMessage(in TrafficLogEntry entry)
    {
        var identity = entry.Identity;
        return new TrafficLogMessage
        {
            At = entry.At.ToUnixTimeMilliseconds(),
            Revision = entry.Revision,
            ProxyId = entry.ProxyId,
            Method = entry.Method,
            Path = entry.Path,
            Status = entry.Status,
            DurationMs = _time.GetElapsedTime(entry.StartTimestamp, entry.EndTimestamp).TotalMilliseconds,

            // FR-4.7 bilinmeyen istemciyi IPv6None ile gösterir; kayıtta adres yoktur.
            ClientIp = entry.ClientIp is { } address && !address.Equals(IPAddress.IPv6None) ? address.ToString() : null,
            CorrelationId = entry.CorrelationId,
            TraceId = Forwarding.GatewayTrafficMiddleware.TraceId(entry.TraceParent),
            ErrorCode = entry.ErrorCode,
            ConsumerId = identity?.ConsumerId,
            CredentialId = identity?.CredentialId,
            AuthMethod = identity?.Method,
            ProxyKeyClientId = identity?.ProxyKeyClientId,
            Trace = entry.Trace?.ToMessage(),
        };
    }
}
