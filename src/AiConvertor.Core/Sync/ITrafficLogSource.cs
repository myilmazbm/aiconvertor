namespace AiConvertor.Core.Sync;

/// <summary>
/// Trafik logu kaynağı portu (K-036 (a), (b)): Gateway uygular, Agent kullanır, Host bağlar. Agent log gönderim turunu bu
/// portla yapar; Gateway'in iç tiplerine ve Spi'ye başvurmaz (docs/senkron-protokolu.md "Log gönderimi").
/// </summary>
/// <remarks>
/// Sözleşme:
/// <list type="bullet">
/// <item>İş parçacığı güvenlidir. Null ya da aralık dışı argüman dışında istisna fırlatmaz.</item>
/// <item><see cref="Open"/> çağrılana dek kaynak kayıt biriktirmez (bağımsız gateway'de log yoktur).</item>
/// <item>Verilen her kayıt <see cref="TrafficLogRules.IsValidRecord"/>'dan geçer.</item>
/// </list>
/// </remarks>
public interface ITrafficLogSource
{
    /// <summary>Kaynağı açar: bundan sonraki istekler kaydedilir. İkinci çağrı etkisizdir.</summary>
    void Open();

    /// <summary>
    /// Bekleyen kayıtlardan en çok <paramref name="maxRecords"/> tanesini yazım sırasıyla <paramref name="destination"/>'ın
    /// sonuna ekler ve eklenen sayıyı döndürür; bekleyen kayıt yoksa 0. Liste temizlenmez: Agent aynı listeyi turlar
    /// arasında yeniden kullanır. Alınan kayıt kaynaktan çıkar.
    /// </summary>
    /// <param name="destination">Kayıtların ekleneceği liste.</param>
    /// <param name="maxRecords">1..<see cref="SyncProtocol.MaxLogRecordsPerBatch"/>.</param>
    /// <exception cref="ArgumentNullException"><paramref name="destination"/> null.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxRecords"/> aralık dışında.</exception>
    int Take(List<TrafficLogMessage> destination, int maxRecords);
}
