using AiConvertor.Core.Outbound;
using AiConvertor.Gateway.Snapshots;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// Trafik hattının Outbound Guard'ına etkin snapshot'ın kurallarını verir (3M-9, 5G-8). Tutucu <see cref="Apply"/>'ı
/// takas öncesi kanca olarak, referans değişiminden önce çağırır; istemci önbelleği tutucuya başvurmaz ve
/// <c>SnapshotHolder → gözlemciler → GatewayHttpClient → OutboundGuard → SnapshotHolder</c> döngüsü servis
/// konumlayıcısız çözülür. Kurallar her bağlantıda okunur: takas sonraki bağlantılara uygulanır. Yeni snapshot'ı gören
/// her okuyucu yeni kuralları da görür; gözlemciler (aktif health check) ve takası bekleyenler de öyle. Olası tek
/// karışım, takastan hemen önce başlamış bir isteğin yeni kurallarla bağlantı açmasıdır. Aynı örnek etkin giden kurallar
/// portudur (<see cref="IActiveOutboundRules"/>, K-031 (i)): dış kimlik sağlayıcısı çağrıları ortamın kurallarını buradan
/// okur.
/// </summary>
internal sealed class OutboundRulesSource : IActiveOutboundRules
{
    private OutboundRules _rules = OutboundRules.Empty;

    /// <summary>Etkin snapshot'ın kuralları; henüz takas yoksa boş kurallar.</summary>
    public OutboundRules Current => Volatile.Read(ref _rules);

    /// <summary>
    /// <paramref name="next"/>'in kurallarını yürürlüğe koyar. Yazma, tutucunun referans değişiminden önce yapılır;
    /// değişim tam bir bariyer olduğu için yeni snapshot'ı okuyan, kuralları da yeni okur.
    /// </summary>
    public void Apply(CompiledSnapshot next)
    {
        ArgumentNullException.ThrowIfNull(next);
        Volatile.Write(ref _rules, next.OutboundRules);
    }
}
