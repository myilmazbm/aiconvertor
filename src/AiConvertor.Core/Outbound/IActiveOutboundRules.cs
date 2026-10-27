namespace AiConvertor.Core.Outbound;

/// <summary>
/// Etkin snapshot'ın giden bağlantı kuralları (K-031 (i)): Gateway uygular, Policies kullanır. Dış kimlik sağlayıcısı
/// çağrıları (uzak JWKS, introspection) ortamın kurallarıyla Outbound Guard'dan geçer; port guard'ın kural kaynağıdır
/// (<c>new OutboundGuard(() =&gt; rules.Current, …)</c>).
/// </summary>
public interface IActiveOutboundRules
{
    /// <summary>Etkin kurallar. Her bağlantıda okunur; snapshot takası sonraki bağlantılara böyle yansır. Null dönmez.</summary>
    OutboundRules Current { get; }
}
