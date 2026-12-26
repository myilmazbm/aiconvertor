using System.Buffers;
using System.Diagnostics.Metrics;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using AiConvertor.Analytics;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Common;
using AiConvertor.ControlPlane.Access;
using AiConvertor.ControlPlane.Audit;
using AiConvertor.ControlPlane.Certificates;
using AiConvertor.ControlPlane.Configuration;
using AiConvertor.ControlPlane.Consumers;
using AiConvertor.ControlPlane.Deployment;
using AiConvertor.ControlPlane.Http;
using AiConvertor.ControlPlane.Logs;
using AiConvertor.ControlPlane.Proxies;
using AiConvertor.ControlPlane.Security;
using AiConvertor.ControlPlane.Sync;
using AiConvertor.ControlPlane.TestConsole;
using AiConvertor.ControlPlane.Tracing;
using AiConvertor.ControlPlane.Workers;
using AiConvertor.Core.Metrics;
using AiConvertor.Storage;
using AiConvertor.Storage.Sqlite;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AiConvertor.ControlPlane.Hosting;

/// <summary>
/// Kontrol düzleminin barındırma API'si (K-016): kendi <see cref="WebApplication"/>'ı, Kestrel'i ve DI kabı. Yönetim
/// dinleyicisi loopback'te düz HTTP, her adreste işletmeci sertifikasıyla HTTPS olabilir (K-022, K-025). İç dinleyici
/// (<c>/internal/sync/v1</c>) aynı uygulamada TLS ile açılır; hat yerel porta göre ayrılır (K-023, 4M-9). Ayrıntı:
/// docs/yonetim-api.md "Çalıştırma ve yapılandırma", docs/senkron-protokolu.md "İç dinleyici ve iş yükü kimliği".
/// </summary>
public static class ControlPlaneHostingExtensions
{
    internal const string ForwardedHeadersKey = "ForwardedHeaders_Enabled";
    internal const string KestrelEndpointsKey = "Kestrel:Endpoints";
    internal const string AllowedHostsKey = "AllowedHosts";

    internal const string AllowedHostsMessage = "AllowedHosts is not supported on the control plane; the management "
        + "listener checks Host names itself (ControlPlane:ManagementHostNames) and the internal listener authenticates "
        + "workers with mTLS.";

    /// <summary>
    /// Kestrel gövde sınırı: en büyük uç sınırı (içe aktarma, <see cref="ManagementRequestLimits.ImportBodyBytes"/>).
    /// </summary>
    internal const long MaxRequestBodySize = ManagementRequestLimits.ImportBodyBytes;

    /// <summary>
    /// İç dinleyicide bir uzak adresten en çok eşzamanlı bağlantı (5G-3). NAT arkasında 256 HTTP/2 ya da ~85 HTTP/1.1
    /// Worker'ı karşılar; yapılandırılabilir olması M9 ölçümüne bağlıdır.
    /// </summary>
    internal const int InternalMaxConnectionsPerAddress = 256;

    /// <summary>
    /// İç dinleyicide toplam en çok eşzamanlı bağlantı (5G-3): MR-13'ün 500 Worker'ı × HTTP/1.1 yedeğindeki ~3
    /// bağlantının ~5 katı.
    /// </summary>
    internal const int InternalMaxConnections = 8_192;

    /// <summary>
    /// İç dinleyicide HTTP/2 bağlantısı başına en çok eşzamanlı akış (5G-3, K-023). Worker'ın bağlantısında aynı anda en
    /// çok ~5 akış vardır (olay akışı, rapor, sayaç, yenileme, snapshot); Agent'ın istemcisi
    /// (<c>EnableMultipleHttp2Connections = true</c>) sınırı aşan istek için yeni bir bağlantı açar. Sınır, kimliksiz bir
    /// adresin bağlantı sınırını akışlarla katlamasını önler.
    /// </summary>
    internal const int InternalMaxStreamsPerConnection = 8;

    // Kazıma başına bir ayırma; tampon gerekirse büyür.
    private const int MetricsBufferSize = 16 * 1024;

    private static readonly byte[] LiveBody = "{\"status\":\"live\"}"u8.ToArray();

    private static readonly List<SslApplicationProtocol> ManagementApplicationProtocols = [SslApplicationProtocol.Http11];

    /// <summary>
    /// <c>ControlPlane</c> yapılandırmasını denetler, servisleri kaydeder, yönetim ve iç dinleyicileri Kestrel'e ekler.
    /// Dinleyiciler kodla açıldığı için <c>--urls</c> ve <c>ASPNETCORE_URLS</c> yok sayılır. Geçersiz yapılandırmada
    /// uygulama kurulmadan <see cref="ControlPlaneConfigurationException"/> fırlatır. Veri dizini, master key, depo, iç
    /// CA ve sayaç bölümü anahtarı başlatmada hazırlanır; hataları <c>StartAsync</c>'ten fırlar. HTTPS yönetim
    /// dinleyicisinin sertifikası da başlatmada, uygulamanın <see cref="TimeProvider"/>'ıyla ve veri dizinine dokunulmadan
    /// yüklenir; dosyalar değişince süreç yeniden başlatılmadan yenilenir (<see cref="ManagementCertificateSource"/>).
    /// İki TLS dinleyicisinin el sıkışma süresi DI'daki
    /// <see cref="ControlPlaneTlsOptions"/>'tandır (K-032); aralık dışı değer sertifika hatası gibi fırlar.
    /// </summary>
    public static WebApplicationBuilder AddControlPlane(this WebApplicationBuilder builder) =>
        AddControlPlane(builder, InternalMaxConnectionsPerAddress, InternalMaxConnections);

    /// <summary>
    /// <see cref="AddControlPlane(WebApplicationBuilder)"/>; iç dinleyicinin bağlantı sınırları verilir (testler).
    /// </summary>
    internal static WebApplicationBuilder AddControlPlane(this WebApplicationBuilder builder,
        int internalMaxConnectionsPerAddress, int internalMaxConnections)
    {
        ArgumentNullException.ThrowIfNull(builder);

        RejectUnsafeFrameworkSettings(builder.Configuration);
        var options = ControlPlaneOptions.Load(builder.Configuration, builder.Environment.ContentRootPath);

        var services = builder.Services;
        var runtimeInfo = new ControlPlaneRuntimeInfo(options.DataDirectory);
        services.AddSingleton(options);
        services.AddSingleton(runtimeInfo);
        services.TryAddSingleton(TimeProvider.System);

        // K-032: el sıkışma süresi yalnız DI'dan gelir; sonradan eklenen kayıt (testlerin configureServices'i) kazanır.
        services.TryAddSingleton(ControlPlaneTlsOptions.Default);
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IPostConfigureOptions<LoggerFilterOptions>, SuppressFrameworkRequestLogs>());

        // Sertifika kaynağı Kestrel kurulurken (StartAsync, başlatıcıdan önce) çözülür: süre denetimi ve yoklama
        // uygulamanın saatini kullanır, yükleme hatası veri dizinine dokunulmadan fırlar. DI kapanışta (Kestrel durduktan
        // sonra) dispose eder.
        if (options.ManagementCertificateFiles is { } certificateFiles)
        {
            services.AddSingleton(provider => new ManagementCertificateSource(certificateFiles,
                provider.GetRequiredService<TimeProvider>(), provider.GetRequiredService<IMeterFactory>(),
                provider.GetRequiredService<ILogger<ManagementCertificateSource>>()));
        }

        services.AddSingleton<SecretProtector>();
        services.AddSingleton<InternalCa>();

        // Kurucusu internal'dır (iç tipler alır); tip genel olduğu için Host testleri örneği buradan çözer.
        services.AddSingleton(provider => new CounterPartitionKey(provider.GetRequiredService<SecretProtector>(),
            provider.GetRequiredService<IConfigStore>(), provider.GetRequiredService<ILogger<CounterPartitionKey>>()));

        // Fabrikayla kurulur: DI kapanışta depoyu dispose eder ve bağlantı havuzu boşalır.
        services.AddSingleton<IConfigStore>(provider =>
            new SqliteConfigStore(options.DatabasePath, provider.GetRequiredService<TimeProvider>()));

        // Parola ayarı yapılandırmadan okunmaz; yalnız DI'daki örnek değiştirilir. Denetim başlatıcıdadır, çünkü
        // configureServices bu metottan sonra çalışır.
        services.AddSingleton(new PasswordHashingOptions());
        services.AddSingleton<IPasswordHasher, PasswordHasher>();
        services.AddSingleton<LoginGate>();
        services.AddSingleton<LoginThrottle>();
        services.AddSingleton<AuditBudget>();
        services.AddSingleton<TokenService>();
        services.AddSingleton<AdminBootstrap>();
        services.AddSingleton<AccessEndpoints>();
        services.AddSingleton<EnvironmentRevisions>();
        services.AddSingleton<EnvironmentEndpoints>();
        services.AddSingleton<SystemSettingsEndpoints>();
        services.AddSingleton<VariableStore>();
        services.AddSingleton<VariableEndpoints>();
        services.AddSingleton<ProxyEndpoints>();
        services.AddSingleton<ProxyKeyEndpoints>();
        services.AddSingleton<ProxyOpenApiEndpoints>();

        // Çekici IDnsResolver ve LoopbackOutboundExemption'ı DI'da varsa kullanır; ikisi de yalnız testlerde kaydedilir.
        services.AddSingleton<ImportSourceFetcher>();

        // İçe aktarma yuvaları da uygulama başınadır (T-M9e-04 Karar 2): aynı süreçteki iki uygulama paylaşmaz.
        services.AddSingleton<ImportSlots>();
        services.AddSingleton<ImportEndpoints>();

        // Test isteğinin göndericisi de aynı kuraldadır (K-037 (h)): DNS çözücü ve loopback istisnası yalnız testlerde.
        services.AddSingleton<TestRequestSender>();

        // Yuvalar uygulama başınadır (G-3): aynı süreçteki iki kontrol düzlemi uygulaması onları paylaşmaz.
        services.AddSingleton<TestRequestSlots>();
        services.AddSingleton<TestRequestEndpoints>();

        // Politika fabrikalarını Host ve testler kaydeder (AddPolicies); kayıt başlatıcıda denetlenir.
        services.AddSingleton<ControlPlanePolicyRegistry>();
        services.AddSingleton<RevisionCodec>();
        services.AddSingleton<RevisionFeed>();
        services.AddSingleton<SnapshotComposer>();
        services.AddSingleton<DeploymentService>();
        services.AddSingleton<ActiveRevisionGate>();
        services.AddSingleton<DeploymentEndpoints>();
        services.AddSingleton<RevisionSnapshotExport>();
        services.AddSingleton<SigningKeys>();
        services.AddSingleton<SigningKeyEndpoints>();
        services.AddSingleton<ConsumerEndpoints>();
        services.AddSingleton<EnvironmentCertificates>();
        services.AddSingleton<EnvironmentCertificateEndpoints>();
        services.AddSingleton<TracingEndpoints>();
        services.AddSingleton<AuditEndpoints>();
        ManagementAuthorization.AddManagementAccess(services);

        // Log deposu (K-036 (d)): logs.db başlangıçta oluşturulmaz, ilk alımda ya da aramada açılır; CP başlangıcı ve
        // yönetim işlemleri ona bağlı değildir (MR-8). Testler ITrafficLogStore'u ConfigureServices ile değiştirebilir.
        services.AddAnalytics(options.Logs);
        services.AddSingleton<LogSearchEndpoints>();

        // İç dinleyici. Ret sayacı uygulamanın IMeterFactory'siyle kurulur (Gateway'deki düzen); AddMetrics seçenek
        // kaydını TryAdd'siz ekler, ikinci çağrı yinelenen kayıt bırakmasın. Uçlar InternalEndpoint örnekleri olarak
        // kaydedilir; testler ConfigureServices ile kendi uçlarını ekler.
        if (!services.Any(descriptor => descriptor.ServiceType == typeof(IMeterFactory)))
        {
            services.AddMetrics();
        }

        services.AddSingleton<SyncRejections>();
        services.AddSingleton(provider => new InternalConnectionLimiter(
            internalMaxConnectionsPerAddress, internalMaxConnections, provider.GetRequiredService<SyncRejections>()));
        services.AddSingleton<WorkerRegistry>();
        services.AddSingleton<InternalTls>();
        services.AddSingleton<InternalRouter>();
        services.AddSingleton(provider => CaEndpoint.Create(provider.GetRequiredService<InternalCa>()));
        services.AddSingleton<EnrollmentEndpoints>();
        services.AddSingleton(provider => provider.GetRequiredService<EnrollmentEndpoints>().Enroll);
        services.AddSingleton(provider => provider.GetRequiredService<EnrollmentEndpoints>().Renew);
        services.AddSingleton<WorkerStatusTracker>();
        services.AddSingleton<SyncEndpoints>();
        services.AddSingleton(provider => provider.GetRequiredService<SyncEndpoints>().Events);
        services.AddSingleton(provider => provider.GetRequiredService<SyncEndpoints>().Poll);
        services.AddSingleton(provider => provider.GetRequiredService<SyncEndpoints>().Snapshot);
        services.AddSingleton(provider => provider.GetRequiredService<SyncEndpoints>().Report);
        services.AddSingleton<IdentitySetComposer>();
        services.AddSingleton<IdentityEndpoint>();
        services.AddSingleton(provider => provider.GetRequiredService<IdentityEndpoint>().Endpoint);
        // Tüketici döngüsü barındırılan servistir: kullanıcı servisleri web sunucusundan önce başladığı için döngü Kestrel
        // dinlemeye başlamadan çalışır ve kapanışta beklenir. Testlerin yerine koyduğu örnek de aynı kayıtla başlar.
        services.AddSingleton<CounterMerger>();
        services.AddHostedService(provider => provider.GetRequiredService<CounterMerger>());
        services.AddSingleton<CounterEndpoint>();
        services.AddSingleton(provider => provider.GetRequiredService<CounterEndpoint>().Endpoint);
        services.AddSingleton<LogIngestEndpoint>();
        services.AddSingleton(provider => provider.GetRequiredService<LogIngestEndpoint>().Endpoint);
        services.AddSingleton<WorkerEndpoints>();
        services.AddHostedService<ControlPlaneInitializer>();

        // Başlatıcının işi StartingAsync'tedir; izleyicinin ilk denetimi hazır depoyu ve master key'i bulur.
        services.AddSingleton<EnvironmentCertificateMonitor>();
        services.AddHostedService(provider => provider.GetRequiredService<EnvironmentCertificateMonitor>());

        // Yönetim portunun /metrics ucu: yalnız bu uygulamanın fabrikasının Meter'ları yazılır ("all" rolünde Worker'ınki
        // ayrıdır). Worker durumu göstergesi depoyu arka planda okur; geri çağrısı yalnız son sonucu yayımlar.
        services.AddSingleton(provider => new PrometheusExporter(provider.GetRequiredService<IMeterFactory>()));
        services.AddSingleton<WorkerStatusGauge>();
        services.AddHostedService(provider => provider.GetRequiredService<WorkerStatusGauge>());

        // preferHostingUrls açıkken Kestrel kodla açılan dinleyiciyi --urls adresleriyle değiştirirdi.
        builder.WebHost.PreferHostingUrls(false);
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            // Denetim dinleyiciler eklenmeden yapılır: aralık dışı değer Kestrel seçenekleri çözülürken (sertifika
            // yüklemesiyle aynı anda) fırlar ve hiçbir dinleyici açılmaz.
            var tls = kestrel.ApplicationServices.GetRequiredService<ControlPlaneTlsOptions>();
            tls.Validate();

            kestrel.AddServerHeader = false;
            kestrel.Limits.MaxRequestBodySize = MaxRequestBodySize;
            kestrel.Limits.MaxConcurrentUpgradedConnections = 0;

            // Ayar sunucu geneldir ama yalnız iç dinleyiciyi etkiler: bu Kestrel'de yalnız yönetim (HTTP/1.1) ve iç
            // dinleyici vardır; "all" rolünde Worker düzlemi ayrı bir WebApplication'dır.
            kestrel.Limits.Http2.MaxStreamsPerConnection = InternalMaxStreamsPerConnection;

            // Yönetim dinleyicisi yalnız HTTP/1.1'dir (SK-9): HTTPS'te ALPN yalnız http/1.1 sunar; HTTP/2 akış sıfırlama
            // yüzeyi açılmaz. Sertifika her el sıkışmada kaynağın güncel bağlamından gelir (kesintisiz yenileme).
            var endpoint = options.Management;
            Action<ListenOptions> management = listen =>
            {
                listen.Protocols = HttpProtocols.Http1;
                ManagementCertificateSource? source = null;
                if (endpoint.Https)
                {
                    var certificates = kestrel.ApplicationServices.GetRequiredService<ManagementCertificateSource>();
                    source = certificates;
                    listen.UseHttps(new TlsHandshakeCallbackOptions
                    {
                        OnConnection = _ => ValueTask.FromResult(ManagementTlsOptions(certificates)),
                        HandshakeTimeout = tls.HandshakeTimeout,
                    });
                }

                // Kaynak, konsolun yerel API kanalının pin'idir (LocalManagementTarget, K-037 (b)).
                runtimeInfo.SetManagement(listen, source);
            };
            if (endpoint.Address is null)
            {
                kestrel.ListenLocalhost(endpoint.Port, management);
            }
            else
            {
                kestrel.Listen(endpoint.Address, endpoint.Port, management);
            }

            // İç dinleyici: TLS ayarları her bağlantıda InternalTls'ten gelir (döndürülen sunucu sertifikası, isteğe
            // bağlı istemci sertifikası). Kestrel'in ClientCertificateMode'u kullanılmaz; ALPN'i geri çağrı belirler.
            // Bağlantı sınırı TLS'ten önce eklenir: sınırı aşan bağlantı el sıkışmasına ve zincir kurulumuna ulaşmaz.
            kestrel.Listen(options.Internal.Address, options.Internal.Port, listen =>
            {
                listen.Protocols = HttpProtocols.Http1AndHttp2;
                listen.Use(next =>
                {
                    var limiter = kestrel.ApplicationServices.GetRequiredService<InternalConnectionLimiter>();
                    return connection => limiter.OnConnectionAsync(connection, next);
                });
                listen.UseHttps(new TlsHandshakeCallbackOptions
                {
                    OnConnection = context =>
                        kestrel.ApplicationServices.GetRequiredService<InternalTls>().CreateOptionsAsync(context),
                    HandshakeTimeout = tls.HandshakeTimeout,
                });
                runtimeInfo.SetInternal(listen);
            });
        });
        return builder;
    }

    /// <summary>
    /// Hattı kurar. İlk adım porta göre ayrımdır (4M-9): iç dinleyicinin portundan gelen istek yalnız iç yönlendiriciye
    /// gider ve yönetim hattına hiç girmez. Yönetim hattı: korelasyon, istisna ve durum kodu eşlemesi (istemci iptali
    /// yalnız Debug), Host denetimi (loopback adları, bağlantının yerel adresi ve <c>ControlPlane:ManagementHostNames</c>;
    /// DNS rebinding'e karşı), routing, kimlik doğrulama, fail-closed yetkilendirme,
    /// <c>GET /health/live</c>, <c>GET /metrics</c> (<c>viewer</c>; <c>/v1</c> ve OpenAPI belgesi dışında),
    /// <c>GET /v1/openapi.json</c>, erişim, ortam, sistem ayarı, değişken, proxy, proxy key, proxy OpenAPI'si, içe
    /// aktarma, dağıtım, Worker kaydı, Worker durumu, imza anahtarı, tüketici, kimlik bilgisi, ortam sertifikası, izleme,
    /// log arama, audit arama ve test isteği uçları.
    /// <see cref="AddControlPlane"/> çağrılmış olmalıdır.
    /// Kesinleşmiş yapılandırmada yasaklı çerçeve ayarı varsa <see cref="ControlPlaneConfigurationException"/>, aynı iç
    /// uç (yöntem, yol) iki kez kayıtlıysa <see cref="InvalidOperationException"/> fırlatır.
    /// </summary>
    public static WebApplication UseControlPlane(this WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);

        // AddControlPlane'den sonra eklenen bir yapılandırma kaynağı denetimi atlatmasın.
        RejectUnsafeFrameworkSettings(app.Configuration);

        // Yönlendirici burada çözülür: yinelenen uç kaydı ilk istekte değil, uygulama kurulurken fırlar. Bağlanmamış iç
        // dinleyicinin portu 0'dır ve hiçbir istekle eşleşmez: bellek içi sunucunun (TestServer) isteğinde LocalPort da
        // 0'dır ve istek yönetim hattına gider.
        var runtimeInfo = app.Services.GetRequiredService<ControlPlaneRuntimeInfo>();
        var router = app.Services.GetRequiredService<InternalRouter>();
        app.MapWhen(context => IsInternalRequest(context, runtimeInfo), branch => branch.Run(router.InvokeAsync));

        app.UseMiddleware<CorrelationMiddleware>();
        app.UseMiddleware<ExceptionMiddleware>();

        // Routing'den önce: reddedilen istek hiçbir uca, kimlik doğrulamaya, giriş kısıtlamasına ya da audit'e ulaşmaz.
        app.UseMiddleware<ManagementHostMiddleware>();

        // Routing açıkça burada kurulur: uç seçimi hata ara katmanının içinde kalır. Yetkilendirmenin fallback politikası
        // eşleşmeyen yola ve 405 reddetme ucuna da uygulanır; kimliksiz çağıran orada da 401 alır.
        app.UseRouting();
        app.UseAuthentication();
        app.UseAuthorization();

        app.MapGet("/health/live", WriteLiveAsync).AllowAnonymous();

        // Dışa aktarıcı burada çözülür: ölçümleri uygulama başlamadan dinlemeye başlar. Uç işaretsiz bir GET'tir; rol
        // kuralı viewer ister (MR-15).
        var exporter = app.Services.GetRequiredService<PrometheusExporter>();
        app.MapGet("/metrics", context => WriteMetricsAsync(context, exporter));

        var v1 = app.MapGroup("/v1");
        v1.MapGet("/openapi.json", WriteOpenApiAsync).AllowAnonymous();
        AccessEndpoints.Map(v1);
        EnvironmentEndpoints.Map(v1);
        SystemSettingsEndpoints.Map(v1);
        VariableEndpoints.Map(v1);
        ProxyEndpoints.Map(v1);
        ProxyKeyEndpoints.Map(v1);
        ProxyOpenApiEndpoints.Map(v1);
        ImportEndpoints.Map(v1);
        DeploymentEndpoints.Map(v1);
        WorkerEndpoints.Map(v1);
        SigningKeyEndpoints.Map(v1);
        ConsumerEndpoints.Map(v1);
        EnvironmentCertificateEndpoints.Map(v1);
        TracingEndpoints.Map(v1);
        LogSearchEndpoints.Map(v1);
        AuditEndpoints.Map(v1);
        TestRequestEndpoints.Map(v1);
        return app;
    }

    /// <summary>
    /// Yönetim dinleyicisinin el sıkışma seçenekleri: TLS 1.2/1.3, ALPN yalnız <c>http/1.1</c>, istemci sertifikası
    /// istenmez (kimlik oturum ya da API token'ıdır). Bağlam çevrimdışıdır (<see cref="ManagementCertificate.Context"/>).
    /// </summary>
    internal static SslServerAuthenticationOptions ManagementTlsOptions(ManagementCertificateSource source) =>
        new SslServerAuthenticationOptions
        {
            ServerCertificateContext = source.Current.Context,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            ApplicationProtocols = ManagementApplicationProtocols,
            ClientCertificateRequired = false,

            // İstemci sertifikası istenmez; yine de sunulan bir zincir kurulurken ağdan indirme yapılmaz (K-031 (f)).
            CertificateChainPolicy = new X509ChainPolicy
            {
                DisableCertificateDownloads = true,
                RevocationMode = X509RevocationMode.NoCheck,
            },
        };

    /// <summary>
    /// Hat ayrımı (4M-9): istek iç dinleyicinin bağlı portundan geldiyse true. Bağlanmamış iç dinleyicinin portu 0'dır
    /// ve hiçbir istekle eşleşmez.
    /// </summary>
    internal static bool IsInternalRequest(HttpContext context, ControlPlaneRuntimeInfo runtimeInfo)
    {
        var port = runtimeInfo.BoundInternalPort;
        return port != 0 && context.Connection.LocalPort == port;
    }

    private static Task WriteLiveAsync(HttpContext context)
    {
        var response = context.Response;
        response.Headers.CacheControl = CorrelationMiddleware.NoStore;
        response.ContentType = "application/json; charset=utf-8";
        response.ContentLength = LiveBody.Length;
        return response.Body.WriteAsync(LiveBody).AsTask();
    }

    // Eşzamanlı kazımalar sırayı iş parçacığı tutmadan bekler (PrometheusExporter.WriteToAsync, 7G-3).
    private static async Task WriteMetricsAsync(HttpContext context, PrometheusExporter exporter)
    {
        var buffer = new ArrayBufferWriter<byte>(MetricsBufferSize);
        await exporter.WriteToAsync(buffer, context.RequestAborted);
        var response = context.Response;
        response.Headers.CacheControl = CorrelationMiddleware.NoStore;
        response.ContentType = PrometheusExporter.ContentType;
        response.ContentLength = buffer.WrittenCount;
        await response.Body.WriteAsync(buffer.WrittenMemory);
    }

    private static Task WriteOpenApiAsync(HttpContext context)
    {
        var response = context.Response;
        var document = ManagementApiDocument.Utf8;
        response.ContentType = "application/json";
        response.ContentLength = document.Length;
        return response.Body.WriteAsync(document).AsTask();
    }

    private static void RejectUnsafeFrameworkSettings(IConfiguration configuration)
    {
        // Varsayılan web host bu ayarla ForwardedHeadersMiddleware'i her kaynağa güvenerek hattın başına ekler; sahte
        // X-Forwarded-For RemoteIpAddress'i ve şemayı değiştirirdi.
        if (bool.TryParse(configuration[ForwardedHeadersKey], out var forwardedHeaders) && forwardedHeaders)
        {
            throw new ControlPlaneConfigurationException(
                $"{ForwardedHeadersKey} is not supported; the management listener does not trust forwarded headers.");
        }

        // Yapılandırmadan açılan dinleyiciler ManagementUrl kurallarının (düz HTTP yalnız loopback'te) dışında kalırdı.
        if (configuration.GetSection(KestrelEndpointsKey).GetChildren().Any())
        {
            throw new ControlPlaneConfigurationException(
                $"{KestrelEndpointsKey} is not supported; use {ControlPlaneOptions.ManagementUrlKey}.");
        }

        // Varsayılan web host'un HostFiltering'i hattın başında, porta göre hat ayrımından önce çalışır; iç dinleyicideki
        // Worker isteklerini gövdesiz 400 ile keserdi (4M-9). Yönetim dinleyicisi Host kümesini kendisi denetler.
        // Yalnız her Host'u kabul eden "*" (Host'un appsettings.json varsayılanı) geçerlidir; Gateway'deki karşılığı M-7.
        var allowedHosts = configuration[AllowedHostsKey];
        if (!string.IsNullOrEmpty(allowedHosts) && !string.Equals(allowedHosts, "*", StringComparison.Ordinal))
        {
            throw new ControlPlaneConfigurationException(AllowedHostsMessage);
        }
    }
}
