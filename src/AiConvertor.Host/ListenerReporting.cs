using AiConvertor.ControlPlane.Hosting;
using AiConvertor.Gateway.Hosting;
using AiConvertor.Host.Hosting;

namespace AiConvertor.Host;

/// <summary>
/// Dinleyici raporunun bağlantı kodu: portları <see cref="ControlPlaneRuntimeInfo"/> ve <see cref="GatewayListenerInfo"/>'dan
/// okur ve her dinleyici için bir <see cref="ListenerReport.ListenerBound"/> olayı yazar. Olay uygulamanın kendi
/// log hattına gider. Rapor dinleyiciler bağlandıktan sonra yazılır: kontrol düzlemi, <c>worker</c> ve
/// <c>gateway-standalone</c> için <c>ApplicationStarted</c>'ta; <c>all</c> rolündeki Worker düzlemi için
/// <see cref="WorkerPlaneService"/> onu başlattıktan sonra.
/// </summary>
internal static class ListenerReporting
{
    /// <summary>Kontrol düzleminin yönetim ve iç dinleyicilerini uygulama başlayınca raporlar.</summary>
    internal static void ReportControlPlaneOnStart(WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);
        app.Lifetime.ApplicationStarted.Register(() => WriteControlPlane(app.Services));
    }

    /// <summary>Veri düzleminin dinleyicilerini uygulama başlayınca raporlar (<see cref="WriteGateway"/>).</summary>
    internal static void ReportGatewayOnStart(WebApplication app, string plane)
    {
        ArgumentNullException.ThrowIfNull(app);
        app.Lifetime.ApplicationStarted.Register(() => WriteGateway(app, plane));
    }

    /// <summary>
    /// Veri düzleminin trafik ve işletim dinleyicilerini, <c>Gateway:Listeners:Https</c> yapılandırılmışsa HTTPS trafik
    /// dinleyicisini de raporlar. Dinleyiciler bağlanmış olmalıdır.
    /// </summary>
    internal static void WriteGateway(WebApplication app, string plane)
    {
        ArgumentNullException.ThrowIfNull(app);
        var listeners = app.Services.GetRequiredService<GatewayListenerInfo>();
        var logger = Logger(app.Services);
        ListenerReport.ListenerBound(logger, plane, ListenerReport.Traffic, listeners.TrafficPort);
        ListenerReport.ListenerBound(logger, plane, ListenerReport.Operations, listeners.OperationsPort);

        // Yapılandırma kurulumda doğrulandı; burada yalnız HTTPS dinleyicisinin açılıp açılmadığı okunur.
        if (GatewayListenerOptions.Load(app.Configuration).HttpsEndPoint is not null)
        {
            ListenerReport.ListenerBound(logger, plane, ListenerReport.Https, listeners.HttpsPort);
        }
    }

    private static void WriteControlPlane(IServiceProvider services)
    {
        var runtime = services.GetRequiredService<ControlPlaneRuntimeInfo>();
        var logger = Logger(services);
        ListenerReport.ListenerBound(logger, ListenerReport.ControlPlane, ListenerReport.Management,
            runtime.ManagementPort);
        ListenerReport.ListenerBound(logger, ListenerReport.ControlPlane, ListenerReport.Internal, runtime.InternalPort);
    }

    private static ILogger Logger(IServiceProvider services) =>
        services.GetRequiredService<ILoggerFactory>().CreateLogger(ListenerReport.Category);
}
