namespace AiConvertor.Core.Sync;

/// <summary>
/// İzleme denetimi portu (K-036 (e)): Gateway uygular, Agent kullanır, Host bağlar. Agent olay akışındaki
/// <c>tracing</c> satırını Gateway'in iç tiplerine başvurmadan uygular (docs/senkron-protokolu.md "İzleme komutu").
/// </summary>
/// <remarks>
/// Sözleşme:
/// <list type="bullet">
/// <item><see cref="Apply"/> senkrondur, iş parçacığı güvenlidir ve istisna fırlatmaz.</item>
/// <item>Komut kalan süreyi taşır. Uygulayıcı bitişi kendi saatiyle hesaplar: yerel şimdi +
/// <c>min(Seconds, </c><see cref="SyncProtocol.MaxTracingSeconds"/><c>)</c> sn. <c>Seconds</c> ≤ 0 izlemeyi kapatır.</item>
/// <item>Son komut öncekinin yerini alır.</item>
/// </list>
/// </remarks>
public interface ITracingControl
{
    /// <summary>İzleme komutunu uygular: izlemeyi açar, süresini yeniler ya da kapatır.</summary>
    void Apply(TracingCommand command);
}

/// <summary>Bir izleme komutu: ortamın izleme oturumunun Worker'a ulaşan hali.</summary>
/// <param name="Id">Oturumun <c>tracing_id</c>'si; yalnız değişim belirtecidir.</param>
/// <param name="ProxyId">Proxy süzgeci; null ise bütün proxy'ler izlenir.</param>
/// <param name="Seconds">Kalan süre (sn); ≤ 0 izlemeyi kapatır, <see cref="SyncProtocol.MaxTracingSeconds"/>'ı aşan
/// değer ona indirilir.</param>
public readonly record struct TracingCommand(long Id, string? ProxyId, int Seconds);
