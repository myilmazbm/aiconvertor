using AiConvertor.Core.Outbound;

namespace AiConvertor.Agent;

/// <summary>
/// Agent → kontrol düzlemi bileşen kanalının handler seçenekleri (K-029). Yalnız kodla verilir: Host'ta DI'dan,
/// testlerde <see cref="WorkerAgent"/> kurucusundan. Yapılandırma dosyasından okunmaz (K-012'deki "yalnız DI" emsali).
/// </summary>
/// <remarks>
/// <see cref="AgentOptions"/> (yapılandırmadan okunan) ile karışmasın diye ayrı tiptir; Gateway de
/// <see cref="OutboundHandlerOptions"/> kullandığı için o tip DI'a doğrudan kaydedilmez. Kayıttaki CA çekimi ve oturum
/// kanalı aynı seçenekleri kullanır.
/// </remarks>
public sealed class AgentChannelOptions
{
    /// <summary>
    /// Ürün varsayılanı: <see cref="OutboundHandlerOptions.Default"/> (5 sn bağlantı süresi, 2 dk havuz ömrü).
    /// </summary>
    public static AgentChannelOptions Default { get; } = new();

    /// <summary>Kanal handler'ının seçenekleri; yönlendirme sayısı 0 olmalıdır.</summary>
    public OutboundHandlerOptions Handler { get; init; } = OutboundHandlerOptions.Default;
}
