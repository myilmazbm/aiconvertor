using System.Diagnostics.Metrics;
using AiConvertor.Analytics.Logs;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AiConvertor.Analytics;

/// <summary>Analytics modülünün servis kayıtları.</summary>
public static class AnalyticsServiceCollectionExtensions
{
    /// <summary>
    /// Log deposunu, saklama budamasını ve log alımını kaydeder: seçenekler, <see cref="SqliteTrafficLogStore"/> (tek örnek;
    /// <see cref="ITrafficLogStore"/> olarak da), saklama servisi, <see cref="TrafficLogIngest"/>,
    /// <see cref="TimeProvider.System"/> (yoksa) ve <see cref="IMeterFactory"/> (yoksa, <c>AddMetrics</c>). Depo
    /// kurulurken dosyaya dokunulmaz; dosya ilk kullanımda açılır. Kayıtlar <c>TryAdd*</c> ile yapılır: önceden kayıtlı
    /// bir <see cref="ITrafficLogStore"/> korunur; budama ve alım onu kullanır. DI kabı depoyu kapanışta dispose eder.
    /// </summary>
    public static IServiceCollection AddAnalytics(this IServiceCollection services, TrafficLogStoreOptions options)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);

        services.TryAddSingleton(TimeProvider.System);

        // AddMetrics seçenek kaydını TryAdd'siz ekler; ikinci çağrı yinelenen kayıt bırakmasın.
        if (!services.Any(descriptor => descriptor.ServiceType == typeof(IMeterFactory)))
        {
            services.AddMetrics();
        }

        services.TryAddSingleton(options);
        services.TryAddSingleton(sp => new SqliteTrafficLogStore(sp.GetRequiredService<TrafficLogStoreOptions>(),
            sp.GetRequiredService<TimeProvider>(),
            sp.GetService<ILogger<SqliteTrafficLogStore>>() ?? NullLogger<SqliteTrafficLogStore>.Instance));
        services.TryAddSingleton<ITrafficLogStore>(sp => sp.GetRequiredService<SqliteTrafficLogStore>());
        services.TryAddSingleton(sp => new TrafficLogIngest(sp.GetRequiredService<ITrafficLogStore>(),
            sp.GetRequiredService<TimeProvider>(), sp.GetRequiredService<IMeterFactory>()));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IHostedService, LogRetentionService>(
            sp => new LogRetentionService(sp.GetRequiredService<ITrafficLogStore>(),
                sp.GetRequiredService<TrafficLogStoreOptions>(), sp.GetRequiredService<TimeProvider>(),
                sp.GetService<ILogger<LogRetentionService>>() ?? NullLogger<LogRetentionService>.Instance)));
        return services;
    }
}
