using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

namespace AiConvertor.Core.Outbound;

/// <summary>
/// Yerel API kanalının hedefi (K-037 (b); docs/mimari.md §7 "Yerel API kanalı"): kontrol düzleminin bağlı yönetim
/// dinleyicisinin uç noktası ve isteğe bağlı sunucu sertifikası pin'i. Pin varsa kanal HTTPS'tir, yoksa düz HTTP'dir.
/// Hedef kullanıcı girdisinden gelmez; handler'ı <see cref="OutboundGuard.CreateLocalApiHandler"/> kurar.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>Düz HTTP yalnız loopback'tedir (127.0.0.0/8, <c>::1</c>, IPv4-eşlenmiş loopback): kanal makineden çıkmaz.</item>
/// <item>Pin olsa da <see cref="OutboundGuard.AlwaysBlocked"/>'taki loopback dışı adresler (meta, link-local, belirtilmemiş,
/// çoklu yayın) reddedilir.</item>
/// <item>Uç nokta kurucuda kopyalanır ve her okumada kopya döner: doğrulanan adres sonradan değiştirilemez.</item>
/// </list>
/// </remarks>
public sealed class LocalApiTarget
{
    private readonly IPAddress _address;

    /// <param name="endPoint">Yönetim dinleyicisinin uç noktası; port 0 olamaz.</param>
    /// <param name="serverCertificatePin">
    /// HTTPS'te sunucu sertifikasının tek güven ölçütü (ör. yönetim sertifikasının güncel ya da emeklilik süresindeki
    /// yaprağı); null ise kanal düz HTTP'dir.
    /// </param>
    /// <exception cref="ArgumentNullException"><paramref name="endPoint"/> null.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Port 0.</exception>
    /// <exception cref="ArgumentException">
    /// Pin yokken adres loopback değil ya da pin varken adres daima engelli ve loopback değil.
    /// </exception>
    public LocalApiTarget(IPEndPoint endPoint, Func<X509Certificate2, bool>? serverCertificatePin)
    {
        ArgumentNullException.ThrowIfNull(endPoint);
        if (endPoint.Port == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(endPoint), "The local API target port must not be 0.");
        }

        var address = Copy(endPoint.Address);
        if (serverCertificatePin is null && !IsLoopback(address))
        {
            throw new ArgumentException(
                "Plain HTTP local API targets must be loopback addresses; use a certificate pin.", nameof(endPoint));
        }

        if (serverCertificatePin is not null && OutboundGuard.IsAlwaysBlockedExceptLoopback(address))
        {
            throw new ArgumentException(
                "The local API target address is always blocked (metadata, link-local, unspecified or multicast).",
                nameof(endPoint));
        }

        _address = address;
        Port = endPoint.Port;
        ServerCertificatePin = serverCertificatePin;
        var scheme = Https ? Uri.UriSchemeHttps : Uri.UriSchemeHttp;
        BaseAddress = Uri.TryCreate(
                string.Create(CultureInfo.InvariantCulture, $"{scheme}://{new IPEndPoint(address, Port)}/"),
                UriKind.Absolute, out var baseAddress)
            ? baseAddress
            : throw new ArgumentException("The local API target address cannot form a URI.", nameof(endPoint));
    }

    /// <summary>Hedefin uç noktası; her okuma yeni bir kopyadır.</summary>
    public IPEndPoint EndPoint => new(Copy(_address), Port);

    /// <summary>Pin verildiyse true: kanal HTTPS'tir.</summary>
    public bool Https => ServerCertificatePin is not null;

    /// <summary>Kanalın taban adresi (ör. <c>http://127.0.0.1:5000/</c>, <c>https://[::1]:5001/</c>).</summary>
    public Uri BaseAddress { get; }

    /// <summary>Hedefin portu.</summary>
    internal int Port { get; }

    /// <summary>Bağlantının kurulacağı adres; kopyası dışarı verilmez.</summary>
    internal IPAddress Address => _address;

    /// <summary>HTTPS'te sunucu sertifikasının pin'i; düz HTTP'de null.</summary>
    internal Func<X509Certificate2, bool>? ServerCertificatePin { get; }

    // IPAddress değiştirilebilir (ScopeId); doğrulanan örnek çağıranla paylaşılmaz.
    private static IPAddress Copy(IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetworkV6
            ? new IPAddress(address.GetAddressBytes(), address.ScopeId)
            : new IPAddress(address.GetAddressBytes());

    // Gömülü IPv4 indirgenmez: NAT64 ya da 6to4 biçimindeki 127.x makineden çıkardı. Yalnız IPv4-eşlenmiş biçim çift
    // yığınlı sokette yerel loopback'tir.
    private static bool IsLoopback(IPAddress address) =>
        address.IsIPv4MappedToIPv6 ? IPAddress.IsLoopback(address.MapToIPv4()) : IPAddress.IsLoopback(address);
}
