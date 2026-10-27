using System.Net;
using AiConvertor.Core.Net;

namespace AiConvertor.ControlPlane.Http;

/// <summary>
/// Kontrol düzleminin istemci adresi kuralları: iç dinleyicinin adres başına bağlantı sınırı (K-023) ve giriş
/// kısıtlamasının istemci anahtarı (K-025) aynı sayaç bölümünü ve aynı makine denetimini kullanır.
/// </summary>
internal static class ClientAddress
{
    private const int Ipv6Bytes = 16;

    /// <summary>
    /// İstemci adresinin sayaç bölümü (<see cref="ClientNetworks.Normalize"/>): IPv4'e eşlenmiş IPv6 → IPv4; diğer IPv6 →
    /// /64 ağ adresi (alt 64 bit sıfır, kapsam kimliği yok); IPv4 aynen. Aynı /64'teki adresler aynı bölümü paylaşır.
    /// </summary>
    /// <remarks>/64 maskesi yalnız Core'daki kuralda hesaplanır; kontrol düzlemi ve politikalar aynı ağı görür.</remarks>
    public static IPAddress Partition(IPAddress address) => ClientNetworks.Normalize(address);

    /// <summary>
    /// İki adres aynı uç mu: IPv4'e eşlenmiş biçimler IPv4'e çevrildikten sonra adres baytları eşitse true (kapsam kimliği
    /// yok sayılır). Önek değil, tam adres karşılaştırılır. Argümanlardan biri null ise false.
    /// </summary>
    /// <remarks>
    /// Çift yığınlı ([::]) dinleyicide IPv4 bağlantısının yerel adresi eşlenmiş biçimdedir. Kapsam kimliği yok sayılır;
    /// <see cref="IPAddress.Equals(object?)"/> onu da karşılaştırır.
    /// </remarks>
    public static bool SameHost(IPAddress? remote, IPAddress? local)
    {
        if (remote is null || local is null)
        {
            return false;
        }

        var left = remote.IsIPv4MappedToIPv6 ? remote.MapToIPv4() : remote;
        var right = local.IsIPv4MappedToIPv6 ? local.MapToIPv4() : local;
        if (left.AddressFamily != right.AddressFamily)
        {
            return false;
        }

        Span<byte> a = stackalloc byte[Ipv6Bytes];
        Span<byte> b = stackalloc byte[Ipv6Bytes];
        return left.TryWriteBytes(a, out var leftLength)
            && right.TryWriteBytes(b, out var rightLength)
            && a[..leftLength].SequenceEqual(b[..rightLength]);
    }
}
