using System.Diagnostics.Metrics;
using AiConvertor.Core.Metrics;
using AiConvertor.Core.Outbound;
using AiConvertor.Core.Sync;
using AiConvertor.Gateway.Forwarding;
using AiConvertor.Gateway.Hosting;
using AiConvertor.Gateway.Logging;
using AiConvertor.Gateway.Policies;
using AiConvertor.Gateway.Snapshots;
using AiConvertor.Gateway.Tls;
using AiConvertor.Gateway.Tracing;
using AiConvertor.Gateway.Upstreams;
using AiConvertor.Spi.Counters;
using AiConvertor.Spi.Policies;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Yarp.ReverseProxy.Forwarder;

namespace AiConvertor.Gateway;

/// <summary>Gateway trafik hattının servis kayıtları.</summary>
public static class GatewayServiceCollectionExtensions
{
    /// <summary>
    /// Trafik hattını kaydeder: snapshot tutucu ve takas gözlemcileri, etkinleştirme portu
    /// (<see cref="ISnapshotActivator"/>; tek örnek), hedef durumu kaydı, politika tür kaydı, yerel
    /// sayaç deposu (<see cref="ICounterStore"/>) ve sayaç alışverişi portu (<see cref="ICounterExchange"/>; depo portu
    /// uygulamıyorsa etkisiz), Outbound Guard'lı istemci önbelleği (bağlantı profili başına bir
    /// invoker; takas gözlemcisidir), aktif health check (takas gözlemcisidir), sunucu TLS kimliği, sertifika süre
    /// izleyicisi ve upstream istemci kimlikleri (takas gözlemcileridir), etkin giden kurallar portu
    /// (<see cref="IActiveOutboundRules"/>; Outbound Guard'ın kural kaynağıyla aynı örnek), metrikler
    /// (<c>AddMetrics</c>, Meter <c>AiConvertor.Gateway</c> ve uygulamanın fabrikasına bağlı
    /// <see cref="PrometheusExporter"/>), trafik logu kuyruğu ve portu
    /// (<see cref="ITrafficLogSource"/>, seçenekler <see cref="TrafficLogOptions"/>), izleme durumu ve portu
    /// (<see cref="ITracingControl"/>), yanıt ön okumasının açma anahtarı (<see cref="ResponseReadAheadOptions"/>;
    /// varsayılanı kapalı; yapılandırmadan okuyan aşırı yükleme
    /// <see cref="AddGateway(IServiceCollection, IConfiguration)"/>'dir) ve bütçesi, YARP iletici, dönüştürücü, deneme
    /// döngüsü (<see cref="UpstreamForwarder"/>) ve middleware. Tür kaydı DI'daki tüm
    /// <see cref="IPolicyFactory"/>'lerden kurulur ve uygulama hattı bağlanırken çözülür; hatalı kayıt uygulamayı başlatmaz. Kayıtlar <c>TryAdd*</c> ile yapılır; iki kez
    /// çağırmak zararsızdır ve önceden yapılan kayıtlar korunur. Loopback istisnası yalnız
    /// <see cref="LoopbackOutboundExemption"/> DI'a kayıtlıysa uygulanır (K-012).
    /// </summary>
    public static IServiceCollection AddGateway(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IDnsResolver, SystemDnsResolver>();

        // Hedef durumu kaydı, istemci önbelleği, aktif health check, sunucu TLS kimliği, sertifika süre izleyicisi ve
        // upstream istemci kimlikleri takası atlatır; takastan sonra etkin snapshot'la uzlaştırılır. Gözlemci sırası kayıt
        // sırasıdır: hedef durumu kaydı, istemci önbelleği (yoklama profilini canlı işaretler), aktif health check, sunucu
        // TLS kimliği (eski bağlamı emekliye ayırır), sertifika süre izleyicisi, upstream istemci kimlikleri (eski kimliği
        // emekliye ayırır). Outbound kuralları referans değişiminden önce güncellenir (tutucu kaydında).
        services.TryAddSingleton<OutboundRulesSource>();

        // Etkin giden kurallar portu (K-031 (i)): Policies, guard'ın kural kaynağıyla aynı örneği Core tipiyle alır.
        services.TryAddSingleton<IActiveOutboundRules>(sp => sp.GetRequiredService<OutboundRulesSource>());
        services.TryAddSingleton<UpstreamStateRegistry>();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<ISnapshotObserver, UpstreamStateRegistry>(
            sp => sp.GetRequiredService<UpstreamStateRegistry>()));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<ISnapshotObserver, GatewayHttpClient>(
            sp => sp.GetRequiredService<GatewayHttpClient>()));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<ISnapshotObserver, ActiveHealthMonitor>(
            sp => sp.GetRequiredService<ActiveHealthMonitor>()));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<ISnapshotObserver, ServerTlsIdentity>(
            sp => sp.GetRequiredService<ServerTlsIdentity>()));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<ISnapshotObserver, TlsCertificateMonitor>(
            sp => sp.GetRequiredService<TlsCertificateMonitor>()));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<ISnapshotObserver, UpstreamClientIdentities>(
            sp => sp.GetRequiredService<UpstreamClientIdentities>()));

        // DI kabı fabrikayla kurduğu tekilleri dispose eder. Sunucu bağlamlarının sertifikaları böylece Kestrel durduktan
        // sonra, kap kapanırken bırakılır (K-031 (e)); süre izleyicisinin zamanlayıcısı durur.
        services.TryAddSingleton(sp => new ServerTlsIdentity(sp.GetRequiredService<TimeProvider>(),
            sp.GetService<ILogger<ServerTlsIdentity>>() ?? NullLogger<ServerTlsIdentity>.Instance,
            sp.GetRequiredService<GatewayMetrics>()));
        services.TryAddSingleton(sp => new TlsCertificateMonitor(sp.GetRequiredService<TimeProvider>(),
            sp.GetService<ILogger<TlsCertificateMonitor>>() ?? NullLogger<TlsCertificateMonitor>.Instance,
            sp.GetRequiredService<GatewayMetrics>()));
        services.TryAddSingleton(sp => new UpstreamClientIdentities(sp.GetRequiredService<TimeProvider>(),
            sp.GetService<ILogger<UpstreamClientIdentities>>() ?? NullLogger<UpstreamClientIdentities>.Instance));

        // DI kabı fabrikayla kurduğu tekili dispose eder; kapanışta zamanlayıcılar durur ve yoklamalar iptal edilir.
        services.TryAddSingleton(sp => new ActiveHealthMonitor(sp.GetRequiredService<GatewayHttpClient>(),
            sp.GetRequiredService<TimeProvider>(),
            sp.GetService<ILogger<ActiveHealthMonitor>>() ?? NullLogger<ActiveHealthMonitor>.Instance));

        // Kural kaynağı takas öncesi kancadır (5G-8): yeni snapshot'ı gören her istek, gözlemci (aktif health check) ve
        // takası bekleyen yeni kuralları kullanır. Gözlemci listesine değil doğrudan tutucuya verilir; kaydedilen hiçbir
        // gözlemci onun önüne geçemez.
        services.TryAddSingleton(sp => new SnapshotHolder(sp.GetServices<ISnapshotObserver>(),
            sp.GetRequiredService<OutboundRulesSource>().Apply,
            sp.GetService<ILogger<SnapshotHolder>>() ?? NullLogger<SnapshotHolder>.Instance));
        services.TryAddSingleton<IGatewayStatus>(sp => sp.GetRequiredService<SnapshotHolder>());
        services.TryAddSingleton(sp => new PolicyRegistry(sp.GetServices<IPolicyFactory>()));

        // Etkinleştirme portu: Agent ve Host iç tiplere erişmeden etkinleştirir; dosya kaynağı aynı örneği kullanır.
        // Kurucu internal olduğu için fabrikayla kaydedilir. Sunucu TLS bağlamı ve upstream istemci kimlikleri derlemede bu
        // tekillerle kurulur.
        services.TryAddSingleton(sp => new GatewaySnapshotActivator(sp.GetRequiredService<SnapshotHolder>(),
            sp.GetRequiredService<PolicyRegistry>(), sp.GetRequiredService<UpstreamStateRegistry>(),
            sp.GetService<ILogger<GatewaySnapshotActivator>>() ?? NullLogger<GatewaySnapshotActivator>.Instance,
            sp.GetRequiredService<ServerTlsIdentity>(), sp.GetRequiredService<UpstreamClientIdentities>()));
        services.TryAddSingleton<ISnapshotActivator>(sp => sp.GetRequiredService<GatewaySnapshotActivator>());

        // DI kabı fabrikayla kurduğu tekili dispose eder; süpürme zamanlayıcısı kapanışta durur. Birleştirme metrikleri
        // uygulamanın IMeterFactory'siyle kurulur (Meter AiConvertor.Gateway).
        services.TryAddSingleton<ICounterStore>(sp => new LocalCounterStore(sp.GetRequiredService<TimeProvider>(),
            sp.GetService<ILogger<LocalCounterStore>>(), sp.GetService<IMeterFactory>()));

        // Sayaç alışverişi portu Core tipiyle kaydedilir (K-024, 5bM-6): Host Agent'a Spi tipini dönüştürmeden bağlar.
        // Port, DI'daki deponun kendisidir; depo başka bir uygulamayla değiştirilmiş ve portu uygulamıyorsa birleştirme
        // olmaz ve etkisiz port verilir.
        services.TryAddSingleton<ICounterExchange>(sp =>
            sp.GetRequiredService<ICounterStore>() as ICounterExchange ?? DisabledCounterExchange.Instance);

        // Guard DI'a kaydedilmez: aynı kaba kendi guard'ını kaydeden başka bir düzlem (URL'den içe aktarma, JWKS)
        // kayıt sırasına göre gateway'in kurallarını devralır ya da kendi kurallarını gateway'e verirdi.
        services.TryAddSingleton(sp =>
        {
            // Kurallar her bağlantıda kural kaynağından okunur; takas sonraki bağlantılara uygulanır. İstemci tutucuya
            // başvurmaz: tutucu bu istemciyi gözlemci olarak kurucusunda alır (3M-9).
            var rules = sp.GetRequiredService<OutboundRulesSource>();
            var guard = new OutboundGuard(() => rules.Current, sp.GetRequiredService<IDnsResolver>(),
                sp.GetService<LoopbackOutboundExemption>());
            return new GatewayHttpClient(guard, sp.GetRequiredService<TimeProvider>());
        });

        // AddHttpForwarder kayıtlarının bir kısmını TryAdd'siz ekler; ikinci çağrı yinelenen kayıt bırakmasın.
        if (!services.Any(descriptor => descriptor.ServiceType == typeof(IHttpForwarder)))
        {
            services.AddHttpForwarder();
        }

        // Sayaçlar uygulamanın IMeterFactory'siyle kurulur (paylaşılan çerçeve; ek paket yok); Meter'ı DI kapanışında
        // fabrika dispose eder. AddMetrics seçenek kaydını TryAdd'siz ekler; ikinci çağrı yinelenen kayıt bırakmasın.
        if (!services.Any(descriptor => descriptor.ServiceType == typeof(IMeterFactory)))
        {
            services.AddMetrics();
        }

        services.TryAddSingleton<GatewayMetrics>();

        // İşletim dinleyicisinin /metrics ucu: yalnız bu uygulamanın fabrikasının Meter'ları yazılır (Gateway, Policies
        // ve varsa Agent); "all" rolünde aynı süreçteki kontrol düzlemi ayrı bir fabrikadır. DI kapanışta dispose eder.
        services.TryAddSingleton(sp => new PrometheusExporter(sp.GetRequiredService<IMeterFactory>()));

        // Trafik logu kuyruğu (K-036 (a)): seçenekler yalnız DI'dandır, sonradan eklenen kayıt kazanır. Port Core
        // tipiyle kaydedilir; Host Agent'a iç tipe erişmeden bağlar. Kuyruk istek hattıyla aynı saati kullanır; aralık
        // dışı kapasite kuyruk çözülürken (uygulama kurulurken) fırlar.
        services.TryAddSingleton(TrafficLogOptions.Default);
        services.TryAddSingleton(sp => new TrafficLogQueue(sp.GetRequiredService<TrafficLogOptions>(),
            sp.GetRequiredService<TimeProvider>(), sp.GetRequiredService<GatewayMetrics>()));
        services.TryAddSingleton<ITrafficLogSource>(sp => sp.GetRequiredService<TrafficLogQueue>());

        // İzleme durumu (K-036 (e)): port Core tipiyle kaydedilir; Host Agent'a iç tipe erişmeden bağlar. Bitiş istek
        // hattıyla aynı saatle hesaplanır.
        services.TryAddSingleton(sp => new TracingState(sp.GetRequiredService<TimeProvider>(),
            sp.GetRequiredService<GatewayMetrics>()));
        services.TryAddSingleton<ITracingControl>(sp => sp.GetRequiredService<TracingState>());

        // Yanıt ön okumasının açma anahtarı (T-M9c-DZ-03): varsayılanı kapalıdır. Yapılandırmalı aşırı yükleme okunan
        // ayarı önce kaydeder; o zaman bu varsayılan eklenmez.
        services.TryAddSingleton(ResponseReadAheadOptions.Default);

        // Yanıt ön okumasının bütçesi Worker geneli tekildir (M9c planı ONAY-3): 32 MiB, proxy payı 8 MiB. Yalnız açık
        // kipte çözülür.
        services.TryAddSingleton(_ =>
            new ReadAheadBudget(ReadAheadBudget.DefaultCapacityBytes, ReadAheadBudget.ProxyShareDivisor));

        // Dönüştürücü hedef durumlarını istek hattıyla aynı saatle okur; parametresiz kurucu sistem saatini kullanırdı.
        // Kapalı kipte bütçe verilmez: dönüştürücü ön okuma yapmaz ve hat bütçeyi hiç çözmez. Açık kipte ön okunan her
        // yanıt read_ahead sayacını artırır.
        services.TryAddSingleton(sp => new GatewayHttpTransformer(sp.GetRequiredService<TimeProvider>(),
            sp.GetRequiredService<ResponseReadAheadOptions>().Enabled ? sp.GetRequiredService<ReadAheadBudget>() : null,
            sp.GetRequiredService<GatewayMetrics>()));
        services.TryAddSingleton<UpstreamForwarder>();
        services.TryAddSingleton<GatewayTrafficMiddleware>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IPostConfigureOptions<LoggerFilterOptions>, SuppressFrameworkRequestLogs>());
        return services;
    }

    /// <summary>
    /// <see cref="AddGateway(IServiceCollection)"/>'i çağırır ve iletimin süreç düzeyindeki ayarını yapılandırmadan okur:
    /// <c>Gateway:ResponseReadAhead:Enabled</c> (<see cref="ResponseReadAheadOptions"/>; 9cM-4). Ürün rolleri
    /// (<c>gateway-standalone</c>, <c>worker</c> ve <c>all</c>) bu aşırı yüklemeyi kullanır. Değer kuralı
    /// <see cref="ResponseReadAheadOptions.Load"/>'dadır; geçersiz değerde uygulama kurulmadan
    /// <see cref="GatewayConfigurationException"/> fırlar (çıkış 2). Okunan ayar çağrı sırasından bağımsız olarak kapalı
    /// varsayılanı yener; sonradan eklenen kayıt (testler) onu yener.
    /// </summary>
    public static IServiceCollection AddGateway(this IServiceCollection services, IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);

        // Bozuk değer kayıttan önce, uygulama kurulmadan başlatmayı durdurur.
        var readAhead = ResponseReadAheadOptions.Load(configuration);
        services.AddSingleton(readAhead);
        return services.AddGateway();
    }

    /// <summary>
    /// İsteğin URL'sini sorgu dizesiyle yazan çerçeve kategorilerini tüm log sağlayıcılarında kapatır (MR-11):
    /// <c>Yarp.ReverseProxy</c> hedef URL'yi (Information) ve istisnayı korelasyon kimliği olmadan (Warning),
    /// <c>Microsoft.AspNetCore.Hosting.Diagnostics</c> "Request starting/finished" kayıtlarını (Information) yazar.
    /// Aynı olayları <see cref="GatewayTrafficMiddleware"/> korelasyon kimliği ve trace-id ile, URL'siz loglar.
    /// </summary>
    /// <remarks>
    /// Sağlayıcıya özgü kural sağlayıcısız kuralı her zaman yendiği için her kayıtlı sağlayıcı tipine ayrıca kural
    /// eklenir. PostConfigure yapılandırma kurallarından sonra çalışır; eşit uzunlukta kategoride sonraki kural kazandığı
    /// için <c>Logging:&lt;Sağlayıcı&gt;:LogLevel:*</c> ve sağlayıcıya özgü filtre fonksiyonları (ör. Windows EventLog
    /// varsayılanı) bastırmayı ezemez. Daha uzun kategoriyle yazılan sağlayıcı kuralı operatörün bilinçli tercihidir.
    /// </remarks>
    private sealed class SuppressFrameworkRequestLogs(IEnumerable<ILoggerProvider> providers)
        : IPostConfigureOptions<LoggerFilterOptions>
    {
        private static readonly string[] Categories = ["Yarp.ReverseProxy", "Microsoft.AspNetCore.Hosting.Diagnostics"];

        public void PostConfigure(string? name, LoggerFilterOptions options)
        {
            ArgumentNullException.ThrowIfNull(options);

            var providerNames = new HashSet<string>(StringComparer.Ordinal);
            foreach (var provider in providers)
            {
                if (provider.GetType().FullName is { } providerName)
                {
                    providerNames.Add(providerName);
                }
            }

            foreach (var category in Categories)
            {
                options.Rules.Add(new LoggerFilterRule(null, category, LogLevel.None, null));
                foreach (var providerName in providerNames)
                {
                    options.Rules.Add(new LoggerFilterRule(providerName, category, LogLevel.None, null));
                }
            }
        }
    }
}
