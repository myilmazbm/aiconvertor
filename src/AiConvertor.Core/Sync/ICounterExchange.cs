namespace AiConvertor.Core.Sync;

/// <summary>
/// Sayaç alışverişi portu (K-024): Gateway uygular, Agent kullanır, Host bağlar. Agent <c>POST counters</c> turunu bu
/// portla yapar; Spi'ye ve Gateway'in iç tiplerine başvurmaz (docs/senkron-protokolu.md "Sayaç birleştirme").
/// </summary>
/// <remarks>
/// Sözleşme:
/// <list type="bullet">
/// <item>İş parçacığı güvenlidir. Null ya da aralık dışı argüman dışında istisna fırlatmaz.</item>
/// <item>Uçuşta en çok bir gönderim vardır; onaylanana ya da atılana dek aynı nesne yeniden gönderilir.</item>
/// </list>
/// </remarks>
public interface ICounterExchange
{
    /// <summary>
    /// Gönderilecek raporu verir. Uçuşta onaylanmamış gönderim varsa aynı nesneyi (aynı epoch, seq ve girişler)
    /// döndürür. Yoksa en çok <paramref name="maxEntries"/> girişlik yeni bir gönderim dondurur; seq bir artar.
    /// Gönderilecek bir şey yoksa null döner.
    /// </summary>
    /// <remarks>
    /// İlk çağrı birleştirmeyi "bağlı" yapar. <paramref name="environment"/> önceki çağrınınkinden farklıysa birleştirme
    /// durumu sıfırlanır ve yeni epoch başlar.
    /// </remarks>
    /// <param name="environment">Worker'ın ortamı (kimliğinden).</param>
    /// <param name="maxEntries">1..<see cref="SyncProtocol.MaxCounterEntriesPerReport"/>.</param>
    /// <exception cref="ArgumentNullException"><paramref name="environment"/> null.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxEntries"/> aralık dışında.</exception>
    CounterReport? PrepareReport(string environment, int maxEntries);

    /// <summary>
    /// <c>counters</c> 200 aldığında çağrılır. <see cref="CounterAck.Epoch"/> güncel epoch'sa ve
    /// <see cref="CounterAck.AppliedSeq"/> uçuştaki seq'ten küçük değilse gönderim onaylanır; aksi halde uçuştaki
    /// gönderim korunur ve yeniden gönderilir.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="ack"/> null.</exception>
    void Complete(CounterAck ack);

    /// <summary>
    /// CP gönderimi kalıcı olarak reddettiğinde (400 <c>invalid_request</c>, 413 <c>payload_too_large</c>) çağrılır.
    /// Uçuştaki gönderim atılır; içindeki anahtarlar süreli olarak yalnız yerel sayılır. Uçuşta gönderim yoksa etkisizdir.
    /// </summary>
    void Reject();
}
