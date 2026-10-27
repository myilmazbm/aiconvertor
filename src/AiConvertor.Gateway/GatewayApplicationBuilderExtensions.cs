using AiConvertor.Gateway.Forwarding;
using AiConvertor.Gateway.Policies;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;

namespace AiConvertor.Gateway;

/// <summary>
/// Gateway trafik hattının tek dinleyicili uygulama hattına bağlanması. Yalnız testler kullanır; roller
/// <see cref="Hosting.GatewayListenerExtensions.UseGatewayListeners"/> ile bağlanır.
/// </summary>
internal static class GatewayApplicationBuilderExtensions
{
    /// <summary>
    /// Trafik hattını terminal işleyici olarak ekler; ardından eklenen middleware çalışmaz. Endpoint routing
    /// (<c>Map*</c>) kullanılmaz: trafik tarafında rota tablosu dışında uç yoktur (docs/mimari.md §3).
    /// <see cref="GatewayServiceCollectionExtensions.AddGateway"/> çağrılmış olmalıdır. Hatalı politika kaydında
    /// <see cref="Hosting.GatewayConfigurationException"/> fırlatır.
    /// </summary>
    public static IApplicationBuilder UseGatewayTraffic(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);

        // Kayıt burada çözülür: hatalı fabrika kaydı ilk snapshot yüklemesinde değil, uygulama kurulurken fırlar.
        _ = app.ApplicationServices.GetRequiredService<PolicyRegistry>();

        // Middleware singleton'dır; istek başına çözülmez.
        var middleware = app.ApplicationServices.GetRequiredService<GatewayTrafficMiddleware>();
        app.Run(middleware.InvokeAsync);
        return app;
    }
}
