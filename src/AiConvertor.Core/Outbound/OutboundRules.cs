using System.Net;

namespace AiConvertor.Core.Outbound;

/// <summary>
/// Ortamın giden bağlantı kuralları. Gömülü IPv4 taşıyan IPv6 adreslerinde (IPv4-eşlenmiş, IPv4-uyumlu, NAT64, 6to4)
/// engel listesi DNS'in döndürdüğü adrese ve gömülü IPv4'e ayrı ayrı uygulanır; biri eşleşirse bağlantı reddedilir.
/// İzin listesi yalnız gömülü IPv4'e uygulanır: izin listesindeki gömülü IPv4 taşıyan IPv6 aralığı (ör.
/// <c>64:ff9b::/96</c>) hiçbir adresi açmaz ve IPv4 olarak yazılmalıdır.
/// </summary>
/// <param name="Allow">
/// Boş değilse yalnız bu ağlara bağlanılır. Gömülü IPv4 taşıyan adreste yalnız gömülü IPv4'e uygulanır. Daima engelli
/// adresleri açamaz.
/// </param>
/// <param name="Deny">
/// Bu ağlara bağlanılmaz; izin listesinden önce uygulanır. DNS'in döndürdüğü adrese ve gömülü IPv4'e ayrı ayrı
/// uygulanır (ör. <c>2002::/16</c> tüm 6to4 adreslerini, <c>::/0</c> NAT64 ve 6to4 dahil tüm IPv6 adreslerini engeller).
/// </param>
public sealed record OutboundRules(IReadOnlyList<IPNetwork> Allow, IReadOnlyList<IPNetwork> Deny)
{
    /// <summary>İzin ve engel listesi olmayan kurallar: yalnız daima engelli adresler reddedilir.</summary>
    public static OutboundRules Empty { get; } = new([], []);
}
