using System.Diagnostics.Metrics;
using AiConvertor.Agent;
using AiConvertor.Core.Outbound;
using AiConvertor.Core.Sync;

namespace AiConvertor.Host;

/// <summary>
/// Agent'ı worker düzleminde barındırır: <see cref="WorkerAgent"/>'ı DI'daki etkinleştirme portu, ad çözücü, saat,
/// olay yazıcısı, metrik fabrikası, sayaç alışverişi portu, kimlik kümesi etkinleştiricisi, trafik logu kaynağı ve izleme
/// portuyla kurar ve uygulama durana dek çalıştırır. Agent çerçevesizdir (ILogger, DI ve barındırma kullanmaz); bağlantı
/// bu sınıftadır. Çalışan Agent iptal dışında istisna taşımaz; durunca dispose edilir. Tek istisna kurulumdur: DI'daki
/// <see cref="AgentChannelOptions"/> geçersizse (<c>Handler</c> null ya da izinli aralığın dışında)
/// <see cref="WorkerAgent"/>'ın kurucusu <see cref="ArgumentException"/> fırlatır. Servis o zaman hatayla biter ve süreç 1
/// koduyla çıkar.
/// </summary>
/// <remarks>
/// Portlar Core tipleridir ve modüllerin kendi kayıtlarından gelir: <see cref="ICounterExchange"/>'i Gateway
/// (<c>AddGateway</c>, K-024), <see cref="IIdentityActivator"/>'ı Policies (<c>AddPolicies</c>, K-028),
/// <see cref="ITrafficLogSource"/>'u ve <see cref="ITracingControl"/>'ü Gateway (<c>AddGateway</c>, K-036 (a), (e))
/// kaydeder. Gateway'in sayaç deposu portu uygulamayan bir uygulamayla değiştirilmişse Gateway etkisiz port kaydeder:
/// Agent'ın sayaç turu hiçbir şey göndermez, birleştirme olmaz ve <c>local+merge</c> sayaçları Worker başına sayılır.
/// <para>
/// <see cref="AgentChannelOptions"/> yalnız DI'dan gelir (K-029, yapılandırma anahtarı yoktur); kayıtlı değilse DI
/// parametrenin varsayılanını (null) verir ve Agent ürün varsayılanını kullanır.
/// </para>
/// <para>
/// Log kaynağı ve izleme portu sondaki isteğe bağlı parametrelerdir: worker rolünde Gateway ikisini de kaydeder ve DI
/// verir. Kayıtlı değilse (Gateway'siz düzenek) null kalır; Agent log döngüsü kurmaz ve senkron istekleri
/// <c>tracing_id</c> taşımaz. Elle kuran çağıranlar (ör. testler) önceki konumsal biçimi değiştirmeden kullanır.
/// </para>
/// </remarks>
internal sealed class AgentHostedService(
    AgentOptions options,
    ISnapshotActivator activator,
    IDnsResolver dnsResolver,
    TimeProvider timeProvider,
    LoggingAgentEvents events,
    IMeterFactory meterFactory,
    ICounterExchange counterExchange,
    IIdentityActivator identityActivator,
    AgentChannelOptions? channelOptions = null,
    ITrafficLogSource? logSource = null,
    ITracingControl? tracingControl = null) : BackgroundService
{
    /// <summary>Agent'a verilen bileşen kanalı seçenekleri; DI'da kayıtlı değilse ürün varsayılanı.</summary>
    internal AgentChannelOptions ChannelOptions => channelOptions ?? AgentChannelOptions.Default;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await using var agent = new WorkerAgent(options, activator, dnsResolver, timeProvider, events,
            new WorkerAgentPorts
            {
                MeterFactory = meterFactory,
                CounterExchange = counterExchange,
                IdentityActivator = identityActivator,
                LogSource = logSource,
                TracingControl = tracingControl,
            },
            channelOptions);
        try
        {
            await agent.RunAsync(stoppingToken);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Uygulama duruyor; trafik düzlemi kendi kapanışını yapar.
        }
    }
}
