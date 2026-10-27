using AiConvertor.Core.Outbound;

namespace AiConvertor.ControlPlane.Http;

/// <summary>
/// Kontrol düzleminin kendi giden istemcilerinin tek fabrikası (Mi-4; MR-15, K-022, K-037 (h)): API tanımı çekimi
/// (<c>ImportSourceFetcher</c>) ve test isteği (<c>TestRequestSender</c>) handler'ı buradan alır. Bağlantı yalnız
/// Outbound Guard'dan geçer ve <c>ControlPlane:Outbound</c> kurallarını kullanır; ortamların <c>outbound</c> listeleri
/// uygulanmaz. Kontrol düzleminde Outbound Guard yalnız bu dosyada kurulur.
/// </summary>
internal static class ControlPlaneOutbound
{
    /// <summary>
    /// Guard'dan geçen yeni bir handler döndürür. Guard DI'a kaydedilmez: kurallar yalnız kontrol düzleminin kendi giden
    /// istekleri içindir. Havuz ömrü guard'ın üst sınırıdır (2 dk): kural değişikliği havuzdaki bağlantılara en geç bu
    /// sürede yansır.
    /// </summary>
    /// <param name="rules">Kontrol düzleminin giden kuralları (<c>ControlPlaneOptions.Outbound</c>).</param>
    /// <param name="dnsResolver">null ise işletim sisteminin çözücüsü; başkasını yalnız testler verir.</param>
    /// <param name="loopbackExemption">Loopback'i açar; yalnız testler DI ile verir (K-012).</param>
    /// <param name="connectTimeout">Bağlantı süresi (TLS el sıkışması dahil); 1–60 sn.</param>
    /// <param name="maxAutomaticRedirections">İzlenecek en çok yönlendirme (yalnız aynı origin'e); 0 izlenmez.</param>
    /// <exception cref="ArgumentOutOfRangeException">Süre ya da yönlendirme sayısı izinli aralığın dışında.</exception>
    public static HttpMessageHandler CreateHandler(OutboundRules rules, IDnsResolver? dnsResolver,
        LoopbackOutboundExemption? loopbackExemption, TimeSpan connectTimeout, int maxAutomaticRedirections = 0)
    {
        ArgumentNullException.ThrowIfNull(rules);
        var guard = new OutboundGuard(() => rules, dnsResolver ?? new SystemDnsResolver(), loopbackExemption);
        return guard.CreateHandler(new OutboundHandlerOptions
        {
            ConnectTimeout = connectTimeout,
            MaxAutomaticRedirections = maxAutomaticRedirections,
        });
    }
}
