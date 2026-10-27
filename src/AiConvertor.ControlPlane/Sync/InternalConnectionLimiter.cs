using System.Net;
using AiConvertor.ControlPlane.Http;
using Microsoft.AspNetCore.Connections;

namespace AiConvertor.ControlPlane.Sync;

/// <summary>
/// İç dinleyicinin bağlantı katmanı ara yazılımı (5G-3; docs/senkron-protokolu.md "İç dinleyici ve iş yükü kimliği"):
/// eşzamanlı bağlantıları bir uzak adres bölümünden (<see cref="ClientAddress.Partition"/>: IPv4 adresi ya da IPv6 /64)
/// ve toplamda sınırlar. TLS'ten önce çalışır (<c>ListenOptions.Use</c>, <c>UseHttps</c>'ten önce). Sınırı aşan bağlantı
/// el sıkışması başlamadan kapatılır ve <see cref="SyncRejections.ConnectionLimit"/> olarak sayılır; iki sınır aynı kodu
/// kullanır. Sayaçlar bağlantı kapanınca azalır.
/// </summary>
/// <remarks>
/// Yalnız toplam sınır olsaydı DMZ'deki tek bir kaynak, el sıkışma zaman aşımı içinde bütün yuvaları tutabilirdi
/// (kimliksiz ve deterministik bir DoS). Adres başına sınır bunu önler. IPv4'e eşlenmiş IPv6 adresi IPv4 sayılır; çift
/// yığınlı dinleyicide aynı kaynak iki adres olarak sayılmaz. Diğer IPv6 adresleri /64 önekiyle sayılır: kendi /64'ü
/// olan tek bir kaynak adres değiştirerek toplam sınırı dolduramaz; aynı /64'teki Worker'lar sınırı paylaşır (aynı NAT
/// gibi). Sayacı sıfıra inen bölüm silinir; bellek eşzamanlı bağlantısı olan bölüm sayısıyla sınırlıdır. Kilit yalnız
/// bağlantı açılış ve kapanışında kısa süre tutulur; istek yolunda değildir.
/// Bu sınıf akışları saymaz. HTTP/2 bağlantısı başına eşzamanlı akış Kestrel'de ayrıca sınırlıdır
/// (<see cref="Hosting.ControlPlaneHostingExtensions.InternalMaxStreamsPerConnection"/>); böylece bağlantı sınırı
/// akışlarla katlanmaz.
/// </remarks>
internal sealed class InternalConnectionLimiter
{
    private readonly SyncRejections _rejections;
    private readonly Lock _gate = new();
    private readonly Dictionary<IPAddress, int> _perPartition = [];
    private int _total;

    /// <exception cref="ArgumentOutOfRangeException">Sınırlardan biri 1'den küçük.</exception>
    public InternalConnectionLimiter(int maxConnectionsPerAddress, int maxConnections, SyncRejections rejections)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxConnectionsPerAddress, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxConnections, 1);
        ArgumentNullException.ThrowIfNull(rejections);
        MaxConnectionsPerAddress = maxConnectionsPerAddress;
        MaxConnections = maxConnections;
        _rejections = rejections;
    }

    /// <summary>Bir uzak adres bölümünden (IPv4 adresi ya da IPv6 /64) en çok eşzamanlı bağlantı.</summary>
    internal int MaxConnectionsPerAddress { get; }

    /// <summary>Toplam en çok eşzamanlı bağlantı.</summary>
    internal int MaxConnections { get; }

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

    /// <summary>
    /// Uzak adresin bölümünün (<see cref="ClientAddress.Partition"/>) şu anda açık bağlantı sayısı. Testlerin eşitleme
    /// noktasıdır.
    /// </summary>
    internal int ActiveConnectionsFrom(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var key = ClientAddress.Partition(address);
        lock (_gate)
        {
            return _perPartition.GetValueOrDefault(key);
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
    /// Bağlantı ara yazılımı: sınır içindeyse bağlantıyı <paramref name="next"/>'e (TLS ve HTTP) verir ve kapanınca
    /// sayaçları azaltır; değilse reddi kaydeder ve bağlantıyı hemen kapatır (Kestrel ara yazılım dönünce kapatır).
    /// </summary>
    public async Task OnConnectionAsync(ConnectionContext connection, ConnectionDelegate next)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(next);

        // TCP dinleyicisinde uzak uç her zaman IP'dir; olmazsa bağlantılar ortak bir anahtarda sayılır ve yine sınırlanır.
        var remote = (connection.RemoteEndPoint as IPEndPoint)?.Address;
        var key = remote is null ? IPAddress.None : ClientAddress.Partition(remote);
        if (!TryAcquire(key))
        {
            _rejections.Record(SyncRejections.ConnectionLimit, remote, null);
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

    private bool TryAcquire(IPAddress key)
    {
        lock (_gate)
        {
            var current = _perPartition.GetValueOrDefault(key);
            if (_total >= MaxConnections || current >= MaxConnectionsPerAddress)
            {
                return false;
            }

            _perPartition[key] = current + 1;
            _total++;
            return true;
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
}
