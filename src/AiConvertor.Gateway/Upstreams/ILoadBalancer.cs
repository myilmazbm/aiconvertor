namespace AiConvertor.Gateway.Upstreams;

/// <summary>
/// Upstream'in primary hedefleri arasında seçim yapar (FR-2.2, Simple mod). Uygulamalar kilitsiz ve thread-safe'dir;
/// <see cref="Next"/> istek yolundadır ve bellek ayırmaz. Seçim kuralları: docs/snapshot-bicimi.md → "Yük dengeleme".
/// </summary>
internal interface ILoadBalancer
{
    /// <summary>[0, hedef sayısı) aralığında bir hedef indeksi döndürür.</summary>
    int Next();
}
