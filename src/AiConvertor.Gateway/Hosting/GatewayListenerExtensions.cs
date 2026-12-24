using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AiConvertor.Core.Configuration;
using AiConvertor.Gateway.Forwarding;
using AiConvertor.Gateway.Policies;
using AiConvertor.Gateway.Snapshots;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;

namespace AiConvertor.Gateway.Hosting;

/// <summary>
/// Veri düzleminin dinleyici katmanı: trafik, işletim ve isteğe bağlı HTTPS trafik dinleyicileri (docs/mimari.md §3).
/// Snapshot kaynağından bağımsızdır; <c>gateway-standalone</c> dosya kaynağıyla, <c>worker</c> senkron istemcisiyle
/// birlikte kullanır.
/// </summary>
public static class GatewayListenerExtensions
{
    internal const string ForwardedHeadersKey = "ForwardedHeaders_Enabled";
    internal const string KestrelEndpointsKey = "Kestrel:Endpoints";
    internal const string AllowedHostsKey = "AllowedHosts";

    internal const string AllowedHostsMessage = "AllowedHosts is not supported on gateway listeners; host matching is "
        + "done by the route table and trusted_forwarded_hosts.";

    /// <summary>İstek gövdesi üst sınırı (2 GiB); Kestrel'in 30 MB varsayılanı akışla iletimi kesmesin (FR-2.10).</summary>
    internal const long MaxRequestBodySize = 2L * 1024 * 1024 * 1024;

    // Encoding.Latin1 kullanılmaz: U+00FF üstündeki karakterleri en yakın ASCII'ye çevirir; bunlar arasında ':', ';', '"'
    // ve '/' vardır. İstisna atan kodlayıcı da kullanılmaz: başlıklar yazılırken fırlar ve istemci yanıtsız kalır.
    private static readonly Encoding ResponseHeaderEncoding = Encoding.GetEncoding("iso-8859-1",
        new EncoderReplacementFallback("?"), DecoderFallback.ReplacementFallback);

    /// <summary>
    /// Çerçeve ayarlarını denetler, <see cref="GatewayListenerOptions"/>'ı okur ve iki düz metin HTTP/1.1 dinleyicisini
    /// Kestrel'e ekler; <c>Gateway:Listeners:Https</c> verilmişse HTTP/1.1 ve HTTP/2 konuşan HTTPS trafik dinleyicisini
    /// de ekler. Dinleyicinin TLS ayarları her bağlantıda etkin snapshot'tan gelir (<see cref="HttpsTrafficTls"/>); el
    /// sıkışma süresi DI'daki <see cref="GatewayTlsOptions"/>'tandır (K-032). <c>Gateway:Listeners:Limits:*</c>
    /// (<see cref="GatewayListenerLimits"/>) verilen veri hızı, HTTP/2 akış ve istek başlıkları zaman aşımı sınırlarını
    /// Kestrel'e atar; bağlantı sınırı verilmişse trafik dinleyicilerine <see cref="TrafficConnectionLimiter"/>'ı ekler.
    /// Dinleyiciler kodla açıldığı için <c>--urls</c> ve <c>ASPNETCORE_URLS</c> yok sayılır. Geçersiz yapılandırmada
    /// <see cref="GatewayConfigurationException"/> fırlatır; aralık dışı el sıkışma süresi aynı istisnayla Kestrel
    /// seçenekleri çözülürken (uygulama kurulurken, başlamadan önce) fırlar. Trafik hattı ayrıca kaydedilmelidir: ürün
    /// rolleri yapılandırma alan <c>AddGateway</c>'i (<see cref="GatewayServiceCollectionExtensions"/>) çağırır; yanıt
    /// ön okumasının anahtarını o okur (9cM-4).
    /// </summary>
    public static WebApplicationBuilder AddGatewayListeners(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        RejectUnsafeFrameworkSettings(builder.Configuration);
        var options = GatewayListenerOptions.Load(builder.Configuration);

        var info = new GatewayListenerInfo();
        builder.Services.AddSingleton(info);

        // İşletim uçlarının /metrics'i AddGateway'in kaydettiği dışa aktarıcıyı kullanır (uygulamanın IMeterFactory'si).
        builder.Services.AddSingleton<OperationsEndpoints>();
        builder.Services.AddSingleton<HttpsTrafficTls>();

        // K-032: el sıkışma süresi yalnız DI'dan gelir; sonradan eklenen kayıt (testler, Host fikstürleri) kazanır.
        builder.Services.TryAddSingleton(GatewayTlsOptions.Default);

        // Sınırlayıcı yalnız bağlantı sınırı verilince kaydedilir; yoksa trafik dinleyicisinde bağlantı ara yazılımı
        // yoktur ve davranış değişmez. Düz ve HTTPS dinleyicileri tek örneği (tek sayacı) paylaşır.
        var limits = options.Limits;
        if (limits.HasConnectionLimit)
        {
            builder.Services.AddSingleton(services => new TrafficConnectionLimiter(limits.MaxConnections,
                limits.MaxConnectionsPerAddress, services.GetRequiredService<GatewayMetrics>(),
                services.GetRequiredService<ILogger<TrafficConnectionLimiter>>()));
        }

        // preferHostingUrls açıkken Kestrel kodla açılan dinleyicileri --urls adresleriyle değiştirir; dinleyiciler
        // port dağıtımının dışında kalırdı.
        builder.WebHost.PreferHostingUrls(false);
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            // Denetim dinleyiciler eklenmeden ve HTTPS dinleyicisi yapılandırılmamış olsa da yapılır (fail-closed, tek
            // yer): aralık dışı değer Kestrel seçenekleri çözülürken fırlar ve hiçbir dinleyici açılmaz.
            var tls = kestrel.ApplicationServices.GetRequiredService<GatewayTlsOptions>();
            tls.Validate();

            kestrel.AddServerHeader = false;
            ConfigureHeaderEncoding(kestrel);
            kestrel.Limits.MaxRequestBodySize = MaxRequestBodySize;

            // Gateway rollerinde bağlantı yükseltme yoktur; bir yol yükseltme denese bile Kestrel reddeder. Sınır bütün
            // dinleyicileri kapsar; işletim dinleyicisi de yükseltme kullanmaz.
            kestrel.Limits.MaxConcurrentUpgradedConnections = 0;

            // Veri hızları, HTTP/2 akış sınırı ve istek başlıkları zaman aşımı sunucu genelidir: işletim dinleyicisini de
            // kapsar. Verilmeyen sınır atanmaz (Kestrel varsayılanı kalır). all rolünde bu Kestrel yalnız Worker
            // düzleminindir (K-016).
            limits.ApplyTo(kestrel.Limits);

            // Bağlantı sınırı TLS'ten önce eklenir: sınırı aşan bağlantı el sıkışmaya ulaşmaz.
            var limiter = kestrel.ApplicationServices.GetService<TrafficConnectionLimiter>();
            kestrel.Listen(options.TrafficEndPoint, listen =>
            {
                listen.Protocols = HttpProtocols.Http1;
                if (limiter is not null)
                {
                    listen.Use(limiter.Middleware);
                }

                info.SetTraffic(listen);
            });
            kestrel.Listen(options.OperationsEndPoint, listen =>
            {
                listen.Protocols = HttpProtocols.Http1;
                info.SetOperations(listen);
            });

            // HTTP/2 yalnız ALPN ile seçilir: düz metin h2c açılmaz. Kestrel'in ClientCertificateMode'u kullanılmaz;
            // sertifika, protokoller ve istemci sertifikası isteği geri çağrıdan gelir.
            if (options.HttpsEndPoint is { } httpsEndPoint)
            {
                var handshake = kestrel.ApplicationServices.GetRequiredService<HttpsTrafficTls>();
                kestrel.Listen(httpsEndPoint, listen =>
                {
                    listen.Protocols = HttpProtocols.Http1AndHttp2;
                    if (limiter is not null)
                    {
                        listen.Use(limiter.Middleware);
                    }

                    listen.UseHttps(new TlsHandshakeCallbackOptions
                    {
                        OnConnection = handshake.CreateOptionsAsync,
                        HandshakeTimeout = tls.HandshakeTimeout,
                    });
                    info.SetHttps(listen);
                });
            }
        });
        return builder;
    }

    /// <summary>
    /// Tek terminal işleyici ekler: istek, bağlantının yerel portuna göre trafik hattına ya da işletim uçlarına gider;
    /// HTTPS trafik portu trafik portu gibi yönlendirilir. Başka bir porttan gelen bağlantı kesilir. Endpoint routing
    /// (<c>Map*</c>) kullanılmaz; böylece trafik tarafında sağlık ucu oluşmaz. <see cref="AddGatewayListeners"/>
    /// çağrılmış olmalıdır. Kesinleşmiş yapılandırmada yasaklı çerçeve ayarı ya da hatalı politika kaydı varsa
    /// <see cref="GatewayConfigurationException"/> fırlatır.
    /// </summary>
    /// <param name="app">Uygulama.</param>
    /// <param name="reservedPathHandler">
    /// Ayrılmış önekteki (<see cref="ReservedPaths"/>) Worker kimlik uçlarının işleyicisi (K-013). Verilirse trafik ve
    /// HTTPS trafik portlarındaki ayrılmış yollu istek snapshot ve politika hattından önce bu işleyiciye gider; hat
    /// dışıdır (korelasyon kimliği, trafik politikaları ve bulkhead yok). İstek yine trafik loguna yazılır (K-036 (a);
    /// <see cref="GatewayTrafficMiddleware.InvokeReservedAsync"/>). Null ise ayrılmış yollar trafik hattında 404
    /// <c>ERR-101</c> alır. İşletim portunda ayrılmış yol özel değildir.
    /// </param>
    public static WebApplication UseGatewayListeners(this WebApplication app,
        RequestDelegate? reservedPathHandler = null)
    {
        ArgumentNullException.ThrowIfNull(app);

        // AddGatewayListeners'tan sonra eklenen bir yapılandırma kaynağı denetimi atlatmasın (G-6).
        RejectUnsafeFrameworkSettings(app.Configuration);

        // Kayıt burada çözülür: hatalı fabrika kaydı ilk snapshot yüklemesinde değil, uygulama kurulurken fırlar.
        _ = app.Services.GetRequiredService<PolicyRegistry>();

        // Bileşenler singleton'dır; istek başına çözülmez. İşletim uçlarıyla çözülen dışa aktarıcı ölçümleri buradan,
        // uygulama başlamadan dinlemeye başlar.
        var info = app.Services.GetRequiredService<GatewayListenerInfo>();
        var traffic = app.Services.GetRequiredService<GatewayTrafficMiddleware>();
        var operations = app.Services.GetRequiredService<OperationsEndpoints>();
        app.Run(httpContext =>
        {
            var port = httpContext.Connection.LocalPort;
            if (port == info.BoundTrafficPort || port == info.BoundHttpsPort)
            {
                // Gateway kimlik uçlarını bilmez, yalnız delegeyi çağırır (Policies'e başvurmaz); sarma yalnız kaydı yazar.
                return reservedPathHandler is not null
                    && ReservedPaths.IsReserved(httpContext.Request.Path.Value ?? string.Empty)
                        ? traffic.InvokeReservedAsync(httpContext, reservedPathHandler)
                        : traffic.InvokeAsync(httpContext);
            }

            if (port == info.BoundOperationsPort)
            {
                return operations.InvokeAsync(httpContext);
            }

            // Port dağıtımı dışındaki bir dinleyiciden gelen istek hiçbir hatta girmez.
            httpContext.Abort();
            return Task.CompletedTask;
        });
        return app;
    }

    /// <summary>
    /// Yanıt başlıkları ISO-8859-1 yazılır: giden handler backend'in başlığını aynı kümeyle okur
    /// (<see cref="Core.Outbound.OutboundGuard"/>), değer istemciye bayt eşit ulaşır (K-018). U+00FF üstü karakter
    /// <c>?</c> olur. İstek başlığının seçicisi atanmaz: Kestrel geçerli UTF-8 ister ve geçersizini 400 ile reddeder.
    /// </summary>
    internal static void ConfigureHeaderEncoding(KestrelServerOptions kestrel) =>
        kestrel.ResponseHeaderEncodingSelector = static _ => ResponseHeaderEncoding;

    private static void RejectUnsafeFrameworkSettings(IConfiguration configuration)
    {
        // Varsayılan web host bu ayarla ForwardedHeadersMiddleware'i her kaynağa güvenerek hattın başına ekler; sahte
        // X-Forwarded-For RemoteIpAddress'i değiştirirdi. İstemci IP'si yalnız trusted_proxies ile belirlenir (FR-4.7).
        // ASPNETCORE_FORWARDEDHEADERS_ENABLED ortam değişkeni de bu anahtara düşer.
        if (bool.TryParse(configuration[ForwardedHeadersKey], out var forwardedHeaders) && forwardedHeaders)
        {
            throw new GatewayConfigurationException(
                $"{ForwardedHeadersKey} is not supported; the client address is resolved with trusted_proxies only.");
        }

        // Yapılandırmadan açılan dinleyiciler port dağıtımının ve işletim/trafik ayrımının dışında kalırdı.
        if (configuration.GetSection(KestrelEndpointsKey).GetChildren().Any())
        {
            throw new GatewayConfigurationException(
                $"{KestrelEndpointsKey} is not supported; listeners are configured with Gateway:Listeners:*.");
        }

        // Varsayılan web host'un HostFiltering'i rota tablosundan önce çalışır ve eşleşmeyen Host'a katalog dışı bir
        // 400 döner (M-7). Yalnız her Host'u kabul eden "*" (Host'un appsettings.json varsayılanı) geçerlidir.
        var allowedHosts = configuration[AllowedHostsKey];
        if (!string.IsNullOrEmpty(allowedHosts) && !string.Equals(allowedHosts, "*", StringComparison.Ordinal))
        {
            throw new GatewayConfigurationException(AllowedHostsMessage);
        }
    }
}

/// <summary>
/// HTTPS trafik dinleyicisinin el sıkışma geri çağrısı (<c>TlsHandshakeCallbackOptions.OnConnection</c>; K-031 (e), (f),
/// (h)). Her yeni bağlantıda etkin snapshot bir kez okunur: rotasyondan sonra yeni bağlantılar yeni bağlamı görür, açık
/// bağlantının bağlamı değişmez. Emekli bağlamın dispose'u <c>ServerTlsIdentity</c>'nin 10 dk kuralıyladır.
/// </summary>
internal sealed partial class HttpsTrafficTls(SnapshotHolder holder, GatewayMetrics metrics,
    ILogger<HttpsTrafficTls> logger)
{
    internal const string NoCertificateMessage = "The active snapshot has no server certificate.";

    private static readonly List<SslApplicationProtocol> ApplicationProtocols =
        [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11];

    // Uyarısı yazılmış son revizyon; aynı revizyonun sonraki retleri yalnız sayılır.
    private WarnedRevision? _warned;

    public ValueTask<SslServerAuthenticationOptions> CreateOptionsAsync(TlsHandshakeCallbackContext context) =>
        ValueTask.FromResult(CreateOptions());

    /// <summary>
    /// Etkin snapshot'ın bağlamıyla el sıkışma seçenekleri. Snapshot yoksa ya da sunucu sertifikası atanmamışsa
    /// <see cref="AuthenticationException"/> fırlatır: el sıkışma kesilir (fail-closed) ve Kestrel bunu yalnız Debug
    /// düzeyinde loglar.
    /// </summary>
    internal SslServerAuthenticationOptions CreateOptions()
    {
        var snapshot = holder.Current;
        if (snapshot?.ServerCertificateContext is not { } certificate)
        {
            Reject(snapshot);
            throw new AuthenticationException(NoCertificateMessage);
        }

        return new SslServerAuthenticationOptions
        {
            ServerCertificateContext = certificate,

            // none'da (varsayılan) sertifika istenmez: tarayıcı seçim penceresi açılmaz ve kimliksiz zincir kurma yüzeyi
            // yoktur. optional'da istenir ama zorunlu değildir; kararı mtls politikası verir.
            ClientCertificateRequired = snapshot.ClientCertificateMode == Core.Configuration.ClientCertificateMode.Optional,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            ApplicationProtocols = ApplicationProtocols,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,

            // SslStream geri çağrıdan önce istemcinin zincirini kurar; varsayılan politika eksik issuer'ı istemcinin
            // seçtiği AIA adresinden, Outbound Guard'ı atlayarak indirirdi (kör SSRF; K-018 M5c notu). Bu zincir yalnız
            // el sıkışmanın tamamlanması içindir, güven kararı vermez: mtls zinciri kendi truststore'uyla kurar (K-031 (j)).
            // Güven kipi mtls kararını değiştirmez; ara depo taramasının ve CPU etkisinin azaldığı ölçümle doğrulanmadı
            // (https-el-sikisma-seli; T-M9c-03 Karar 2, 9cG-4).
            CertificateChainPolicy = new X509ChainPolicy
            {
                DisableCertificateDownloads = true,
                RevocationMode = X509RevocationMode.NoCheck,
                TrustMode = X509ChainTrustMode.CustomRootTrust,
            },
            RemoteCertificateValidationCallback = static (_, _, _, _) => true,
        };
    }

    private void Reject(CompiledSnapshot? snapshot)
    {
        metrics.TlsHandshakeRejectedNoCertificate();

        // Snapshot yokken gateway hazır değildir (/health/ready 503); adı geçecek revizyon olmadığından yalnız sayılır.
        if (snapshot is null)
        {
            return;
        }

        var warned = Volatile.Read(ref _warned);
        if (warned is not null && warned.Revision == snapshot.Revision
            && string.Equals(warned.Environment, snapshot.EnvironmentName, StringComparison.Ordinal))
        {
            return;
        }

        if (ReferenceEquals(Interlocked.CompareExchange(ref _warned,
                new WarnedRevision(snapshot.EnvironmentName, snapshot.Revision), warned), warned))
        {
            LogWithoutCertificate(logger, snapshot.Revision, snapshot.EnvironmentName);
        }
    }

    [LoggerMessage(EventId = 1, EventName = "HttpsListenerWithoutCertificate", Level = LogLevel.Warning,
        Message = "The HTTPS traffic listener rejects TLS handshakes: snapshot revision {Revision} of environment "
            + "{Environment} has no server certificate (environment.tls.server_certificate).")]
    private static partial void LogWithoutCertificate(ILogger logger, long revision, string environment);

    private sealed record WarnedRevision(string Environment, long Revision);
}
