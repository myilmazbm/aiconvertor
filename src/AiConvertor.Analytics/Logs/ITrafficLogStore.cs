using AiConvertor.Core.Sync;

namespace AiConvertor.Analytics.Logs;

/// <summary>
/// Trafik logu deposu (mimari §4.4, K-036 (d)): yapılandırma deposundan ayrı ve boyutu sınırlıdır; şemanın ve sorguların
/// sahibi Analytics'tir. Depo kayıt kuralını uygulamaz; kuralı alım tarafı uygular. Depo hataları
/// <see cref="LogStoreUnavailableException"/> olarak gelir.
/// </summary>
public interface ITrafficLogStore
{
    /// <summary>
    /// Kayıtları verilen ortam ve Worker ile tek işlemde yazar; hata olursa hiçbir kayıt kalmaz. Boş liste depoyu açmaz.
    /// </summary>
    /// <exception cref="ArgumentException">Boş ortam ya da Worker kimliği, null liste ya da null öğe.</exception>
    /// <exception cref="LogStoreUnavailableException">Depo erişilemez ya da dolu.</exception>
    Task WriteAsync(string environment, string workerId, IReadOnlyList<TrafficLogMessage> records, CancellationToken ct);

    /// <summary>
    /// Sorguya uyan kayıtları döndürür. Metinsiz aramada sıra <c>(at, id)</c> azalandır (en yeni kayıt önce); tam metin
    /// aramasında id azalandır. <see cref="TrafficLogQuery.BeforeId"/>'nin kaydı metinsiz aramada bu ortamda yoksa sonuç
    /// boştur (<see cref="TrafficLogQuery"/>).
    /// </summary>
    /// <exception cref="ArgumentException">Sorgu sınır dışı (<see cref="TrafficLogQuery"/>).</exception>
    /// <exception cref="LogStoreUnavailableException">Depo erişilemez ya da arama tavanı dolu.</exception>
    Task<IReadOnlyList<StoredTrafficLog>> SearchAsync(TrafficLogQuery query, CancellationToken ct);

    /// <summary><paramref name="cutoff"/>'tan önceki (<c>at &lt; cutoff</c>) kayıtları siler; silinen sayıyı döndürür.</summary>
    /// <exception cref="LogStoreUnavailableException">Depo erişilemez.</exception>
    Task<int> PruneAsync(DateTimeOffset cutoff, CancellationToken ct);
}
