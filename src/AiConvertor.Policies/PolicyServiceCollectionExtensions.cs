using System.Diagnostics.Metrics;
using AiConvertor.Core.Outbound;
using AiConvertor.Core.Sync;
using AiConvertor.Policies.Authentication;
using AiConvertor.Policies.External;
using AiConvertor.Policies.Security;
using AiConvertor.Policies.Traffic;
using AiConvertor.Policies.Transformation;
using AiConvertor.Spi.Policies;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AiConvertor.Policies;

/// <summary>Yerleşik politikaların DI kaydı (MR-10, derleme zamanı kayıt; K-010).</summary>
public static class PolicyServiceCollectionExtensions
{
    /// <summary>
    /// Yerleşik politika fabrikalarını <see cref="IPolicyFactory"/> olarak ve kayıtlı değilse
    /// <see cref="TimeProvider.System"/>'ı kaydeder; tekrar çağrı yineleme bırakmaz.
    /// </summary>
    /// <remarks>
    /// Sayaç deposunu kaydetmez: fabrikalar onu yalnız kurulumda çözer, böylece yalnız doğrulama yapan host da bu
    /// kayıtla çalışır. Veri düzleminde depoyu Gateway kaydeder. Kimlik kümesi etkinleştiricisi (<see cref="IdentitySetActivator"/>)
    /// tekildir ve <see cref="IIdentityActivator"/> aynı örneği verir; Agent'a portu Host bağlar. Kimlik politikaları ortamı
    /// derlendikleri snapshot'tan alır (SPI 1.5 <see cref="PolicyCreateContext.Environment"/>; MR-4); etkinleştirici
    /// başka servis almaz. Worker kimlik uçları
    /// (<see cref="WorkerIdentityEndpoints"/>) da tekildir; trafik dinleyicisine bağlantı Gateway'dedir.
    /// Dış kimlik sağlayıcısı istemcisi (<see cref="ExternalHttpClient"/>), JWKS ve introspection önbellekleri ve dış çağrı
    /// metrikleri (<see cref="ExternalCallMetrics"/>; <see cref="IMeterFactory"/> yoksa kendi Meter'ı) tekildir ve ilk
    /// çözümde kurulur; etkin giden kurallar portunu (<see cref="IActiveOutboundRules"/>) Gateway kaydeder. Kontrol
    /// düzleminde <c>Create</c> çağrılmadığı için istemci kurulmaz. <see cref="ExternalHttpOptions"/> yalnız DI ile verilir
    /// (K-029).
    /// </remarks>
    public static IServiceCollection AddPolicies(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton(TimeProvider.System);

        services.TryAddSingleton<IdentitySetActivator>();
        services.TryAddSingleton<IIdentityActivator>(provider => provider.GetRequiredService<IdentitySetActivator>());

        // Loglama kaydı olmayan host'ta (ör. yalnız doğrulama) uçlar log yazmadan çözülür.
        services.TryAddSingleton(provider => new WorkerIdentityEndpoints(
            provider.GetRequiredService<IdentitySetActivator>(),
            provider.GetRequiredService<TimeProvider>(),
            provider.GetService<ILogger<WorkerIdentityEndpoints>>() ?? NullLogger<WorkerIdentityEndpoints>.Instance));

        services.TryAddSingleton(ExternalHttpOptions.Default);
        services.TryAddSingleton<IDnsResolver, SystemDnsResolver>();
        services.TryAddSingleton(provider => new ExternalHttpClient(
            provider.GetRequiredService<IActiveOutboundRules>(),
            provider.GetRequiredService<IDnsResolver>(),
            provider.GetService<LoopbackOutboundExemption>(),
            provider.GetRequiredService<ExternalHttpOptions>(),
            provider.GetRequiredService<TimeProvider>()));
        services.TryAddSingleton(provider => new JwksCache(
            provider.GetRequiredService<ExternalHttpClient>(),
            provider.GetRequiredService<TimeProvider>(),
            provider.GetService<ILogger<JwksCache>>() ?? (ILogger)NullLogger.Instance));
        services.TryAddSingleton(provider => new ExternalCallMetrics(provider.GetService<IMeterFactory>()));
        services.TryAddSingleton(provider => new IntrospectionCache(
            provider.GetRequiredService<ExternalHttpClient>(),
            provider.GetRequiredService<ExternalCallMetrics>(),
            provider.GetRequiredService<TimeProvider>(),
            provider.GetService<ILogger<IntrospectionCache>>() ?? (ILogger)NullLogger.Instance));

        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPolicyFactory, IpFilterPolicyFactory>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPolicyFactory, ApiKeyPolicyFactory>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPolicyFactory, BasicAuthPolicyFactory>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPolicyFactory, JwtPolicyFactory>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPolicyFactory, IntrospectionPolicyFactory>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPolicyFactory, MtlsPolicyFactory>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPolicyFactory, ProxyKeyPolicyFactory>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPolicyFactory, HeaderTransformPolicyFactory>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPolicyFactory, RateLimitPolicyFactory>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPolicyFactory, QuotaPolicyFactory>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPolicyFactory, ConcurrencyLimitPolicyFactory>());
        return services;
    }
}
