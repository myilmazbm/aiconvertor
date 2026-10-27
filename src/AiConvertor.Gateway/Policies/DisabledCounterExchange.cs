using AiConvertor.Core.Sync;

namespace AiConvertor.Gateway.Policies;

/// <summary>
/// Sayaç deposu <see cref="ICounterExchange"/>'i uygulamıyorsa kaydedilen etkisiz sayaç alışverişi portu (K-024): hiçbir
/// zaman gönderilecek rapor vermez; Agent'ın sayaç turu boştur (<c>idle</c>) ve kontrol düzlemine <c>counters</c> isteği
/// gitmez. Birleştirme olmaz, <c>local+merge</c> sayaçları Worker başına sayılır.
/// </summary>
/// <remarks>Argüman denetimi portun sözleşmesindeki gibidir; durum tutmaz ve iş parçacığı güvenlidir.</remarks>
internal sealed class DisabledCounterExchange : ICounterExchange
{
    /// <summary>Tek örnek.</summary>
    public static DisabledCounterExchange Instance { get; } = new();

    private DisabledCounterExchange()
    {
    }

    /// <summary>Daima null: gönderilecek bir şey yoktur.</summary>
    public CounterReport? PrepareReport(string environment, int maxEntries)
    {
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxEntries, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(maxEntries, SyncProtocol.MaxCounterEntriesPerReport);
        return null;
    }

    /// <summary>Etkisiz: uçuşta gönderim yoktur.</summary>
    public void Complete(CounterAck ack) => ArgumentNullException.ThrowIfNull(ack);

    /// <summary>Etkisiz: uçuşta gönderim yoktur.</summary>
    public void Reject()
    {
    }
}
