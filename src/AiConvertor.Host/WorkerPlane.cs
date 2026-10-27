using AiConvertor.Agent;
using AiConvertor.Gateway;
using AiConvertor.Gateway.Hosting;
using AiConvertor.Policies;
using AiConvertor.Policies.Authentication;

namespace AiConvertor.Host;

/// <summary>
/// Worker düzleminin bileşimi (docs/mimari.md §3, docs/senkron-protokolu.md "Roller ve bileşim"): trafik hattı, trafik
/// ve işletim dinleyicileri, yerleşik politikalar, Worker kimlik uçları ve Agent. Snapshot'ı ve kimlik kümesini Agent
/// senkronla getirir; <c>ISnapshotActivator</c> ve <c>IIdentityActivator</c> ile etkinleştirir. Kontrol düzleminin
/// servisleri (yapılandırma deposu, yönetim ve iç dinleyici) bu kapta yoktur; Worker yönetim portu açmaz ve yapılandırma
/// deposuna bağlanmaz (MR-14). <c>worker</c> rolü ve <c>all</c> rolünün ikinci uygulaması aynı bileşimi kullanır.
/// </summary>
internal static class WorkerPlane
{
    /// <summary>
    /// Servisleri kaydeder. Dinleyici ve Agent ayarları burada okunur; geçersiz değerde uygulama kurulmadan
    /// <see cref="GatewayConfigurationException"/> ya da <see cref="AgentConfigurationException"/> fırlatır.
    /// </summary>
    internal static void Configure(WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        builder.Services.AddGateway(builder.Configuration);
        builder.AddGatewayListeners();
        builder.Services.AddPolicies();

        var configuration = builder.Configuration;
        var agentOptions = AgentOptions.Load(key => configuration[key], builder.Environment.ContentRootPath);
        builder.Services.AddSingleton(agentOptions);
        builder.Services.AddSingleton<LoggingAgentEvents>();
        builder.Services.AddHostedService<AgentHostedService>();
    }

    /// <summary>
    /// <see cref="Configure"/>'ı çağırır, <paramref name="configureServices"/>'i kayıtlardan sonra uygular, uygulamayı
    /// kurar ve hattı dinleyicilere bağlar. Trafik portunda ayrılmış önekteki istekler Worker kimlik uçlarına gider
    /// (K-013); uçlar politika hattının dışındadır.
    /// </summary>
    internal static WebApplication Build(WebApplicationBuilder builder, Action<IServiceCollection>? configureServices)
    {
        Configure(builder);
        configureServices?.Invoke(builder.Services);
        var app = builder.Build();
        app.UseGatewayListeners(app.Services.GetRequiredService<WorkerIdentityEndpoints>().HandleAsync);
        return app;
    }
}
