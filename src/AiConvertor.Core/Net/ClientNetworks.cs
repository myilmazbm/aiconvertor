using System.Net;
using System.Net.Sockets;

namespace AiConvertor.Core.Net;

/// <summary>
/// İstemci adresinin ağ kuralı: sayaç bölümleri ve adres başına sınırlar bir istemciyi bu ağla tanır. Bölüm metninin
/// biçimi (ör. Policies'teki <c>ip:&lt;adres&gt;/64</c>) ve anahtar biçimi kullanan modüldedir.
/// </summary>
public static class ClientNetworks
{
    private const int Ipv6Bytes = 16;
    private const int Ipv6PrefixBytes = 8;

    /// <summary>
    /// Adresin ağı: IPv4 kendisidir; IPv4'e eşlenmiş IPv6 IPv4'e indirgenir; diğer IPv6 /64 önekidir (alt 64 bit sıfır,
    /// kapsam kimliği düşer). Yeni nesne yalnız IPv6 ve eşlenmiş adreste üretilir.
    /// </summary>
    /// <remarks>
    /// Tek bir IPv6 istemcisi kendi /64'ünde sınırsız kaynak adresi seçebilir; tam adresle sayılsaydı adres değiştirerek
    /// her sınırı aşardı. Çift yığınlı dinleyicide IPv4 bağlantısı eşlenmiş biçimde gelir; IPv4'e indirgenmeseydi aynı
    /// istemci iki ağ sayılırdı.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="address"/> null.</exception>
    public static IPAddress Normalize(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return address;
        }

        if (address.IsIPv4MappedToIPv6)
        {
            return address.MapToIPv4();
        }

        Span<byte> bytes = stackalloc byte[Ipv6Bytes];
        address.TryWriteBytes(bytes, out _);
        bytes[Ipv6PrefixBytes..].Clear();
        return new IPAddress(bytes);
    }
}
