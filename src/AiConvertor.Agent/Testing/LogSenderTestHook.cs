using System.ComponentModel;
using System.Reflection;
using AiConvertor.Agent.Sync;
using AiConvertor.Core.Sync;

namespace AiConvertor.Agent.Testing;

/// <summary>
/// Agent'ın log göndericisinin test kancası (M7 kabulü 7M3-3; docs/mimari.md §5 "Test kancaları", Agent istisnası). Başka
/// modüllerin testleri gerçek göndericinin beklemesini yansımasız kurar ve göndericinin çağrı yığınındaki çerçevelerini
/// tanır. Agent çerçevesizdir ve DI kaydı sunmaz; kanca bu yüzden statiktir.
/// </summary>
/// <remarks>
/// Statik kanca koşulu (M9 planı ONAY-5 (a)): kanca süreç genelinde durum tutmaz ve statik alanı yoktur. Üretim
/// nesnelerinin davranışını değiştirmez. Yalnız çağıranın verdiği bağımlılıklarla kendi kurduğu nesneler üzerinde çalışır.
/// Üretim kodu kancayı çağırmaz.
/// </remarks>
[EditorBrowsable(EditorBrowsableState.Never)]
public static class LogSenderTestHook
{
    /// <summary>
    /// Boş kaynaklı gerçek log göndericisini kurar ve döngüsünü başlatır. Gövde sınırı ürünün sınırıdır
    /// (<see cref="SyncProtocol.MaxLogBatchBodyBytes"/>); kanal verilmez. Kaynak boş olduğu için her tur istek göndermeden
    /// <c>idle</c> biter ve gönderici sonraki tur için <see cref="SyncProtocol.LogSendInterval"/>'ı
    /// <paramref name="timeProvider"/>'da bekler. Bekleme zamanlayıcısı göndericinin çağrı yığınından kurulur. İlk tur
    /// çağrının içinde çalışır. Döngü yalnız <paramref name="cancellationToken"/> ile durur; o zaman
    /// <see cref="LogSenderTestRun.Completion"/> iptal durumuyla biter.
    /// </summary>
    /// <param name="timeProvider">Göndericinin saati; testlerde sahte saat.</param>
    /// <param name="cancellationToken">Döngünün iptal belirteci.</param>
    /// <returns>Çalışan döngü; dispose edilince kancanın kurduğu metrikler bırakılır.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="timeProvider"/> null.</exception>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public static LogSenderTestRun StartIdle(TimeProvider timeProvider, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(timeProvider);
        var source = new IdleLogSource();
        var metrics = new AgentMetrics(meterFactory: null, timeProvider, source.NoCertificate);
        try
        {
            var sender = new LogSender(source, metrics, timeProvider, SyncProtocol.MaxLogBatchBodyBytes);

            // Kaynak boştur: tur gövde yazmadan idle döner ve kanala hiç dokunmaz.
            return new LogSenderTestRun(sender.RunAsync(channel: null!, cancellationToken), metrics);
        }
        catch
        {
            metrics.Dispose();
            throw;
        }
    }

    /// <summary>
    /// <paramref name="method"/> log göndericisinin ya da onun derleyici üretimi iç tiplerinin (async durum makineleri)
    /// yöntemiyse true döner. Yalnız meta veri okunur; null için false.
    /// </summary>
    /// <param name="method">Ör. bir yığın çerçevesinin yöntemi (<c>StackFrame.GetMethod()</c>).</param>
    public static bool IsLogSenderMethod(MethodBase? method)
    {
        for (var type = method?.DeclaringType; type is not null; type = type.DeclaringType)
        {
            if (type == typeof(LogSender))
            {
                return true;
            }
        }

        return false;
    }

    // Kayıt vermeyen kaynak. Sertifika bitişi de yoktur: kancanın metriklerinde kalan süre göstergesi ölçüm üretmez.
    private sealed class IdleLogSource : ITrafficLogSource
    {
        public void Open()
        {
        }

        public int Take(List<TrafficLogMessage> destination, int maxRecords) => 0;

        public DateTimeOffset? NoCertificate() => null;
    }
}

/// <summary>
/// <see cref="LogSenderTestHook.StartIdle"/>'ın başlattığı log göndericisi döngüsü. <see cref="Dispose"/> kancanın kurduğu
/// metrikleri bırakır; döngüyü durdurmaz (döngü çağıranın iptal belirteciyle durur).
/// </summary>
[EditorBrowsable(EditorBrowsableState.Never)]
public sealed class LogSenderTestRun : IDisposable
{
    private readonly AgentMetrics _metrics;

    internal LogSenderTestRun(Task completion, AgentMetrics metrics)
    {
        Completion = completion;
        _metrics = metrics;
    }

    /// <summary>Döngünün görevi; yalnız iptal belirteciyle, iptal durumunda biter.</summary>
    public Task Completion { get; }

    /// <summary>Kancanın kurduğu metrikler; Agent'ın kendi testleri tur sayacını buradan dinler.</summary>
    internal AgentMetrics Metrics => _metrics;

    /// <summary>Kancanın kurduğu metrikleri bırakır. İkinci çağrı etkisizdir.</summary>
    public void Dispose() => _metrics.Dispose();
}
