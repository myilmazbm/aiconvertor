using System.ComponentModel;

namespace AiConvertor.Core.Testing;

/// <summary>
/// Yerel API kanalının bağlantı süresi (TLS el sıkışması dahil; K-037 (b), docs/mimari.md §5 ve §8.1 kural 5). Yalnız
/// testler verir: ürün onu kaydetmez ve yapılandırmadan okunmaz (K-029 emsali). Konsol onu DI'dan okur; kayıt yoksa
/// ürünün 5 sn'lik süresi geçerlidir. Süre 1–60 sn'dir; aralık dışı değer kanalın handler'ı kurulurken
/// <see cref="ArgumentOutOfRangeException"/> verir.
/// </summary>
[EditorBrowsable(EditorBrowsableState.Never)]
public sealed class LocalApiChannelTestOptions
{
    /// <summary>Kanalın bağlantı süresi; değer verilmezse sıfırdır ve handler kurulumu reddedilir.</summary>
    public TimeSpan ConnectTimeout { get; init; }
}
