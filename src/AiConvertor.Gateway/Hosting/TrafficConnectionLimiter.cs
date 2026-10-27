using System.Net;
using AiConvertor.Core.Net;
using Microsoft.AspNetCore.Connections;
using Microsoft.Extensions.Logging;

namespace AiConvertor.Gateway.Hosting;

/// <summary>
/// Trafik dinleyicilerinin bağlantı katmanı ara yazılımı (T-M9b-03; M3 kabulü 3G-1): eşzamanlı bağlantıları toplamda
/// (<c>Gateway:Listeners:Limits:MaxConnections</c>) ve bir uzak adres bölümünden
/// (<c>Gateway:Listeners:Limits:MaxConnectionsPerAddress</c>) sınırlar. Düz ve HTTPS trafik dinleyicileri tek sayacı
/// paylaşır; işletim dinleyicisi sayılmaz. TLS'ten önce çalışır (<c>ListenOptions.Use</c>, <c>UseHttps</c>'ten önce).
/// Sınırı aşan bağlantı el sıkışması ve HTTP başlamadan <see cref="ConnectionContext.Abort()"/> ile kapanır ve
/// <c>aiconvertor.gateway.connections.rejected</c>'ta nedeniyle (<c>total_limit</c> önce, sonra <c>address_limit</c>)
/// sayılır. Sayaçlar bağlantı kapanınca azalır.
/// </summary>
/// <remarks>
/// Bölüm anahtarı <see cref="ClientNetworks.Normalize"/>'dır (kontrol düzleminin <c>ClientAddress.Partition</c>'ı ile
/// aynı kural): IPv4 adresi, IPv4'e eşlenmiş IPv6 için IPv4, öteki IPv6 için /64 öneki. Uzak uç IP değilse bağlantılar
/// <see cref="IPAddress.None"/> bölümünde sayılır ve yine sınırlanır. Sayacı sıfıra inen bölüm silinir; bellek açık
/// bağlantısı olan bölüm sayısıyla sınırlıdır. Kilit yalnız bağlantı açılış ve kapanışında kısa süre tutulur; istek
/// yolunda değildir. Akışlar sayılmaz: HTTP/2 akış sınırı Kestrel'dedir (<c>Http2MaxStreamsPerConnection</c>).
/// </remarks>
internal sealed partial class TrafficConnectionLimiter
{
    private readonly GatewayMetrics _metrics;
    private readonly ILogger<TrafficConnectionLimiter> _logger;
    private readonly Lock _gate = new();
    private readonly Dictionary<IPAddress, int> _perPartition = [];
    private readonly int _maxConnections;
    private readonly int _maxConnectionsPerAddress;
    private int _total;

    /// <exception cref="ArgumentException">İki sınır da null.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Verilen sınır 1'den küçük.</exception>
    public TrafficConnectionLimiter(int? maxConnections, int? maxConnectionsPerAddress, GatewayMetrics metrics,
        ILogger<TrafficConnectionLimiter> logger)
    {
        if (maxConnections is null && maxConnectionsPerAddress is null)
        {
            throw new ArgumentException("At least one connection limit is required.", nameof(maxConnections));
        }

        if (maxConnections is { } total)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(total, 1, nameof(maxConnections));
        }

        if (maxConnectionsPerAddress is { } perAddress)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(perAddress, 1, nameof(maxConnectionsPerAddress));
        }

        ArgumentNullException.ThrowIfNull(metrics);
        ArgumentNullException.ThrowIfNull(logger);
        MaxConnections = maxConnections;
        MaxConnectionsPerAddress = maxConnectionsPerAddress;

        // Verilmeyen sınır hiçbir zaman dolmaz.
        _maxConnections = maxConnections ?? int.MaxValue;
        _maxConnectionsPerAddress = maxConnectionsPerAddress ?? int.MaxValue;
        _metrics = metrics;
        _logger = logger;
    }

    /// <summary>Toplam en çok eşzamanlı bağlantı; verilmediyse null.</summary>
    internal int? MaxConnections { get; }

    /// <summary>Bir uzak adres bölümünden en çok eşzamanlı bağlantı; verilmediyse null.</summary>
    internal int? MaxConnectionsPerAddress { get; }

    /// <summary>Şu anda açık (kabul edilmiş, kapanmamış) bağlantı sayısı. Testlerin eşitleme noktasıdır.</summary>
    internal int ActiveConnections
    {
        get
        {
            lock (_gate)
            {
                return _total;
            }
        }
    }

    /// <summary>Açık bağlantısı olan bölüm sayısı (sayacı sıfıra inen bölüm silinir). Yalnız testler.</summary>
    internal int TrackedPartitions
    {
        get
        {
            lock (_gate)
            {
                return _perPartition.Count;
            }
        }
    }

    /// <summary>
    /// Uzak adresin bölümünün (<see cref="PartitionOf"/>) şu anda açık bağlantı sayısı. Testlerin eşitleme noktasıdır.
    /// </summary>
    internal int ActiveConnectionsFrom(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var key = ClientNetworks.Normalize(address);
        lock (_gate)
        {
            return _perPartition.GetValueOrDefault(key);
        }
    }

    /// <summary>Bağlantının bölüm anahtarı: uzak IP'nin ağı; uzak uç IP değilse <see cref="IPAddress.None"/>.</summary>
    internal static IPAddress PartitionOf(EndPoint? remote) =>
        remote is IPEndPoint ip ? ClientNetworks.Normalize(ip.Address) : IPAddress.None;

    /// <summary><c>ListenOptions.Use</c> için ara yazılım: <paramref name="next"/> TLS ya da HTTP katmanıdır.</summary>
    internal ConnectionDelegate Middleware(ConnectionDelegate next)
    {
        ArgumentNullException.ThrowIfNull(next);
        return connection => OnConnectionAsync(connection, next);
    }

    /// <summary>
    /// Sınır içindeyse bağlantıyı <paramref name="next"/>'e verir ve kapanınca sayaçları azaltır; değilse reddi sayar ve
    /// bağlantıyı hemen keser.
    /// </summary>
    public async Task OnConnectionAsync(ConnectionContext connection, ConnectionDelegate next)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(next);

        var key = PartitionOf(connection.RemoteEndPoint);
        if (TryAcquire(key) is { } reason)
        {
            _metrics.ConnectionRejected(reason);
            LogRejected(_logger, reason);
            connection.Abort();
            return;
        }

        try
        {
            await next(connection);
        }
        finally
        {
            Release(key);
        }
    }

    // Null: kabul edildi; değilse ret nedeni.
    private ConnectionLimitReason? TryAcquire(IPAddress key)
    {
        lock (_gate)
        {
            if (_total >= _maxConnections)
            {
                return ConnectionLimitReason.TotalLimit;
            }

            var current = _perPartition.GetValueOrDefault(key);
            if (current >= _maxConnectionsPerAddress)
            {
                return ConnectionLimitReason.AddressLimit;
            }

            _perPartition[key] = current + 1;
            _total++;
            return null;
        }
    }

    private void Release(IPAddress key)
    {
        lock (_gate)
        {
            _total--;
            var remaining = _perPartition[key] - 1;
            if (remaining == 0)
            {
                _perPartition.Remove(key);
            }
            else
            {
                _perPartition[key] = remaining;
            }
        }
    }

    // Adres yazılmaz: kimliksiz bir kaynağın seli loga adres taşımasın; sayım metriktedir.
    [LoggerMessage(EventId = 1, EventName = "TrafficConnectionRejected", Level = LogLevel.Debug,
        Message = "A traffic listener connection was closed before the handshake: {Reason}.")]
    private static partial void LogRejected(ILogger logger, ConnectionLimitReason reason);
}
