using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AiConvertor.Core.Security;
using AiConvertor.Core.Sync;
using AiConvertor.Core.Testing;

namespace AiConvertor.Core.Outbound;

/// <summary>
/// Platformun giden bağlantılarının tek denetim noktası (MR-15, docs/mimari.md §7). DNS önce çözülür, çözülen
/// adreslerin tamamı denetlenir ve bağlantı denetlenen IP'ye kurulur; DNS rebinding denetim ile bağlantı arasına
/// giremez.
/// </summary>
public sealed class OutboundGuard
{
    internal const string CaMismatchMessage = "The control plane CA certificate does not match the enrollment token.";

    internal static readonly TimeSpan ConnectTimeout = OutboundHandlerOptions.Default.ConnectTimeout;

    // Kural değişikliği havuzdaki bağlantılara en geç bu sürede yansır.
    internal static readonly TimeSpan PooledConnectionLifetime = OutboundHandlerOptions.Default.PooledConnectionLifetime;

    /// <summary>
    /// <see cref="FetchPinnedRootAsync(Uri, ReadOnlyMemory{byte}, TimeProvider, OutboundHandlerOptions, CancellationToken)"/>'in
    /// toplam süresi (bağlantı, TLS, yanıt ve gövde); dört parametreli biçim de bu süreyi kullanır.
    /// </summary>
    internal static readonly TimeSpan CaFetchTimeout = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Yerel API kanalının sabit bağlantı süresi (K-037 (b)). Genel API yalnız test seçeneği alır
    /// (<see cref="LocalApiChannelTestOptions"/>); ürünün yerel hedefin süresini ayarlamasının anlamı yoktur.
    /// </summary>
    internal static readonly TimeSpan LocalApiConnectTimeout = TimeSpan.FromSeconds(5);

    /// <summary>Yerel API kanalının sabit havuz ömrü.</summary>
    internal static readonly TimeSpan LocalApiPooledConnectionLifetime = TimeSpan.FromMinutes(2);

    /// <summary>Yerel API kanalının TLS'teki sunucu adı (SNI); hedefin adresinden bağımsızdır.</summary>
    internal const string LocalApiTlsHost = "localhost";

    private static readonly IPNetwork[] AlwaysBlockedNetworks =
    [
        IPNetwork.Parse("0.0.0.0/8"),
        IPNetwork.Parse("127.0.0.0/8"),
        IPNetwork.Parse("169.254.0.0/16"),
        IPNetwork.Parse("100.100.100.200/32"), // Alibaba Cloud meta
        IPNetwork.Parse("168.63.129.16/32"), // Azure WireServer
        IPNetwork.Parse("224.0.0.0/4"),
        IPNetwork.Parse("255.255.255.255/32"),
        IPNetwork.Parse("::/128"),
        IPNetwork.Parse("::1/128"),
        IPNetwork.Parse("fe80::/10"),
        IPNetwork.Parse("fd00:ec2::254/128"), // AWS IPv6 meta
        IPNetwork.Parse("fd20:ce::254/128"), // GCP IPv6 meta sunucusu
        IPNetwork.Parse("fd00:c1::a9fe:a9fe/128"), // OCI IPv6 IMDS
        IPNetwork.Parse("ff00::/8"),
    ];

    private static readonly IPNetwork LoopbackV4 = IPNetwork.Parse("127.0.0.0/8");
    private static readonly IPNetwork LoopbackV6 = IPNetwork.Parse("::1/128");

    private readonly Func<OutboundRules> _rules;
    private readonly IDnsResolver _dnsResolver;
    private readonly bool _loopbackExempt;

    /// <summary>Guard'ı kurar.</summary>
    /// <param name="rules">
    /// Güncel kurallar. Her denetimde yeniden okunur; snapshot takası sonraki bağlantılara böylece uygulanır.
    /// </param>
    /// <param name="dnsResolver">Ad çözücü.</param>
    /// <param name="loopbackExemption">Yalnız testlerde DI ile verilir; loopback'i daima engelli adımından çıkarır.</param>
    public OutboundGuard(
        Func<OutboundRules> rules, IDnsResolver dnsResolver, LoopbackOutboundExemption? loopbackExemption = null)
    {
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(dnsResolver);
        _rules = rules;
        _dnsResolver = dnsResolver;
        _loopbackExempt = loopbackExemption is not null;
    }

    /// <summary>Kural listelerinin açamadığı ağlar: meta, loopback, link-local, belirtilmemiş ve çoklu yayın.</summary>
    public static IReadOnlyList<IPNetwork> AlwaysBlocked { get; } = Array.AsReadOnly(AlwaysBlockedNetworks);

    /// <summary>
    /// Yönlendirmede yeniden gönderilecek ham istek gövdesi (<see cref="HttpRequestMessage.Options"/> anahtarı; K-041 (j)).
    /// Yalnız <see cref="OutboundHandlerOptions.PreserveRedirectMethod"/> açıkken okunur. Boş değer isteğin gövdesiz
    /// olduğunu söyler. Guard baytları kopyalamaz ve geç biten bir gönderim onları yanıttan sonra da okuyabilir: bellek
    /// değiştirilmez ve havuza iade edilmez.
    /// </summary>
    public static HttpRequestOptionsKey<ReadOnlyMemory<byte>> ReplayBody { get; } = new("AiConvertor.Outbound.ReplayBody");

    /// <summary>
    /// <c>true</c> ise isteğin adresi normalleştirilmeden kurulmuştur
    /// (<see cref="UriCreationOptions.DangerousDisablePathAndQueryCanonicalization"/>; K-042 (m)). Guard yönlendirmenin
    /// <c>Location</c>'ını da aynı kiple kurar ve bu kipte güvenle kurulamayan yönlendirmeyi izlemez.
    /// </summary>
    public static HttpRequestOptionsKey<bool> NonNormalizedUri { get; } = new("AiConvertor.Outbound.NonNormalizedUri");

    /// <summary>
    /// Adresi denetler. Gömülü IPv4 taşıyan IPv6 adreslerinde (IPv4-eşlenmiş, IPv4-uyumlu, NAT64, 6to4) daima
    /// engelli liste ve izin listesi gömülü IPv4'e uygulanır; engel listesi hem özgün adrese hem gömülü IPv4'e
    /// uygulanır.
    /// </summary>
    public OutboundDecision Check(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return Decide(address, _loopbackExempt);
    }

    /// <summary>
    /// Bileşen kanalının IP kuralı: <see cref="Check"/> gibidir, yalnız loopback (127.0.0.0/8, ::1) daima engelli
    /// adımından çıkar. Meta, link-local, belirtilmemiş ve çoklu yayın engelli kalır; izin ve engel listeleri uygulanır.
    /// </summary>
    internal OutboundDecision CheckComponent(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return Decide(address, loopbackOpen: true);
    }

    /// <summary>
    /// Bu guard'dan geçen, <see cref="OutboundHandlerOptions.Default"/> ayarlı yeni bir handler döndürür: yönlendirme
    /// izlenmez. Bkz. <see cref="CreateHandler(OutboundHandlerOptions)"/>.
    /// </summary>
    public HttpMessageHandler CreateHandler() => CreateHandler(OutboundHandlerOptions.Default);

    /// <summary>
    /// Bu guard'dan geçen yeni bir handler döndürür. Proxy, sıkıştırma çözme ve çerez kapalıdır; proxy IP denetimini
    /// atlatamaz. İç handler'ın ayarları dışarıdan değiştirilemez. Yönlendirme iç handler'da değil, guard handler'ının
    /// döngüsünde izlenir: varsayılan olarak yalnız aynı origin'e, <see cref="OutboundHandlerOptions.RedirectOrigins"/>
    /// yazılmışsa o origin'lere de. İzlenmeyen host'a DNS sorgusu ve bağlantı yapılmaz. HTTP/3 kapalıdır:
    /// 3.0 sürümlü ya da <see cref="HttpVersionPolicy.RequestVersionOrHigher"/> politikalı istek
    /// <see cref="HttpRequestError.VersionNegotiationError"/> ile reddedilir. TLS'te sunucunun göndermediği eksik ara
    /// sertifika ağdan (AIA) indirilmez ve iptal denetimi yapılmaz (K-018). Güven sistem köklerinden ya da
    /// <see cref="OutboundHandlerOptions.Truststore"/>'dan gelir (K-031 (d); bkz. <see cref="CreateChainPolicy"/>).
    /// İstek başlığı UTF-8 yazılır, yanıt başlığı ISO-8859-1 okunur (K-018); ayar sabittir.
    /// </summary>
    /// <remarks>
    /// <list type="bullet">
    /// <item>Hata türü sözleşmesi: handler'dan çıkan bağlantı hataları <see cref="HttpRequestException"/>'dır; iç
    /// istisna <see cref="SocketException"/> ya da <see cref="OutboundBlockedException"/>'dır. Kurulur kurulmaz
    /// sıfırlanan bağlantının hatası da buna dahildir.</item>
    /// <item>AIA indirmesi guard'ın dışından bağlantı kurardı (kör SSRF). Ara sertifikasını göndermeyen sunucuya TLS
    /// bağlantısı kurulamaz.</item>
    /// <item><see cref="OutboundHandlerOptions.ClientIdentity"/> doluysa handler o istemci sertifikasını sunar ve TLS
    /// oturumunu sürdürmez (K-041 (c)). Bırakılmış kimlik burada değil istekte reddedilir: iç istisna
    /// <see cref="OutboundClientIdentityException"/>'dır; DNS sorgusu ve bağlantı yapılmaz.</item>
    /// </list>
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> null.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Bir seçenek izinli aralığın dışında.</exception>
    /// <exception cref="ArgumentException">
    /// <see cref="OutboundHandlerOptions.ClientIdentity"/> ile <see cref="OutboundHandlerOptions.RedirectOrigins"/> birlikte
    /// verildi; ileti sabittir ve değer içermez.
    /// </exception>
    public HttpMessageHandler CreateHandler(OutboundHandlerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ValidateOptions(options);

        // Snapshot doğrulaması bu birleşimi zaten reddeder; buradaki ikinci savunmadır (K-041 (m)). Yönlendirilen origin
        // istemci sertifikasını isteyebilir ve kimlik üçüncü tarafa sunulurdu.
        if (options is { ClientIdentity: not null, RedirectOrigins: not null })
        {
            throw new ArgumentException("A client identity cannot be combined with redirect origins.", nameof(options));
        }

        var chainPolicy = CreateChainPolicy(options.Truststore);
        var loopbackOpen = _loopbackExempt;
        var inner = CreateInnerHandler((context, ct) => ConnectAsync(context, loopbackOpen, ct), options);
        var identity = options.ClientIdentity;
        // Ad denetimi SslStream'in varsayılanından gelir; serverAuth EKU'sunu SslStream kendisi ekler.
        inner.SslOptions = new SslClientAuthenticationOptions
        {
            // K-030, K-041 (c): Offline iptal verisi indirtmez; yalnız Windows'ta SChannel kimlik bilgisi önbelleğinin
            // anahtarını sertifikasız handler'larınkinden (NoCheck) ayırır. Sunucu zincirini aşağıdaki politika (NoCheck,
            // indirme yok) belirler. Mekanizma CreateComponentGuardHandler'da yazılıdır.
            CertificateRevocationCheckMode = identity is null ? X509RevocationMode.NoCheck : X509RevocationMode.Offline,
            CertificateChainPolicy = chainPolicy,
            ClientCertificateContext = identity?.Context,

            // Kimlikli bağlantının TLS oturumu sürdürülmez: başka bir bağlantı sertifikalı oturumu devralmasın.
            AllowTlsResume = identity is null,
        };

        // Kestrel istek başlığını UTF-8 çözer, yanıt başlığını ISO-8859-1 yazar (GatewayListenerExtensions): değer iki
        // yönde bayt eşit geçer. Seçici olmadan HTTP istemcisi ASCII dışı istek başlığını göndermeden düşürür.
        inner.RequestHeaderEncodingSelector = static (_, _) => Encoding.UTF8;
        inner.ResponseHeaderEncodingSelector = static (_, _) => Encoding.Latin1;
        return new OutboundGuardHandler(inner, options.MaxAutomaticRedirections,
            ownedCertificates: [.. chainPolicy.CustomTrustStore, .. chainPolicy.ExtraStore], clientIdentity: identity,
            preserveRedirectMethod: options.PreserveRedirectMethod, redirectOrigins: options.RedirectOrigins);
    }

    /// <summary>
    /// Kullanıcı hedefli handler'ın zincir politikası. İstemcideki varsayılan politika eksik issuer'ı yapraktaki AIA
    /// adresinden indirirdi; bu indirme guard'dan geçmez (kör SSRF). Bu yüzden indirme ve iptal denetimi her durumda
    /// kapalıdır (K-018).
    /// <list type="bullet">
    /// <item><paramref name="truststore"/> null: güven sistem köklerinden gelir.</item>
    /// <item>Paketin kendinden imzalı sertifikaları varsa güven yalnız onlardan gelir
    /// (<see cref="X509ChainTrustMode.CustomRootTrust"/>); diğerleri <see cref="X509ChainPolicy.ExtraStore"/>'a girer.</item>
    /// <item>Kendinden imzalı sertifika yoksa güven sistem köklerinden gelir; paketin tamamı ExtraStore'dadır (operatörün
    /// ara sertifika paketi).</item>
    /// </list>
    /// Kurulan sertifikalar yenidir; politikayı kullanan handler onları sahiplenir.
    /// </summary>
    internal static X509ChainPolicy CreateChainPolicy(CertificateBundle? truststore)
    {
        var policy = new X509ChainPolicy
        {
            DisableCertificateDownloads = true,
            RevocationMode = X509RevocationMode.NoCheck,
        };
        if (truststore is null)
        {
            return policy;
        }

        truststore.CreateTrust(out var anchors, out var intermediates);
        if (anchors.Count > 0)
        {
            policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            policy.CustomTrustStore.AddRange(anchors);
        }

        policy.ExtraStore.AddRange(intermediates);
        return policy;
    }

    /// <summary>
    /// Bileşen kanalının (Agent → kontrol düzlemi iç dinleyicisi; K-012 netleştirmesi, K-023) handler'ını döndürür.
    /// </summary>
    /// <remarks>
    /// <list type="bullet">
    /// <item>IP kuralı <see cref="CreateHandler()"/>'ınkidir; yalnız loopback açıktır (bkz. <c>CheckComponent</c>).
    /// Hedef yalnız operatör yapılandırmasından gelir ve sunucu kimliği sabitlenmiş iç CA ile doğrulanır.</item>
    /// <item>Bağlantı zaman aşımı 5 sn, havuz ömrü 2 dk. Yönlendirme izlenmez: 3xx olduğu gibi döner. Proxy, çerez ve
    /// sıkıştırma çözme kapalıdır; HTTP/3 reddedilir.</item>
    /// <item><c>https</c> dışı istek bağlantı kurulmadan <see cref="HttpRequestException"/> alır.</item>
    /// <item>Sunucu sertifikası TLS 1.2/1.3'te, sabitlenmiş köklere zincirle, <see cref="OutboundTlsSettings"/>'in
    /// saatiyle, serverAuth EKU'suyla ve gerekli URI SAN'la doğrulanır; ad denetimi yoktur. Zincir kurulurken eksik
    /// issuer ağdan (AIA) indirilmez: o istek guard'dan geçmezdi.</item>
    /// <item>Sabit istemci sertifikasında (<see cref="OutboundTlsSettings.ForPinnedRootsWithClientCertificate"/>; K-030)
    /// sertifikanın bağlamı (<see cref="SslStreamCertificateContext"/>, çevrimdışı) handler kurulurken bir kez kurulur ve
    /// <see cref="SslClientAuthenticationOptions.ClientCertificateContext"/>'e verilir; bağlantı başına seçim geri çağrısı
    /// yoktur. Sertifika null ise sunulmaz. Handler sertifikayı ve bağlamı dispose etmez. Bu handler'ın Windows kimlik
    /// bilgisi sertifikasız bağlantıların önbellek anahtarına girmez: sertifikasız bağlantı sertifika sunmaz. Temsilcili ayarda
    /// (<see cref="OutboundTlsSettings.ForPinnedRoots"/>) sağlayıcı her yeni bağlantıda çağrılır; null dönerse sertifika
    /// sunulmaz.</item>
    /// <item>Hata türü sözleşmesi: handler'dan çıkan bağlantı hataları <see cref="HttpRequestException"/>'dır; iç
    /// istisna <see cref="SocketException"/> ya da <see cref="OutboundBlockedException"/>'dır. Kurulur kurulmaz
    /// sıfırlanan bağlantının hatası da buna dahildir.</item>
    /// </list>
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="tls"/> null.</exception>
    public HttpMessageHandler CreateComponentHandler(OutboundTlsSettings tls) =>
        CreateComponentHandler(tls, OutboundHandlerOptions.Default);

    /// <summary>
    /// Bileşen kanalının handler'ını verilen bağlantı seçenekleriyle döndürür (K-029). Bağlantı süresi ve havuz ömrü
    /// seçeneklerden gelir; IP kuralı, yalnız https, TLS 1.2/1.3, sabitlenmiş kök, istemci sertifikası (sabit bağlam ya da
    /// sağlayıcı), HTTP/3 reddi ve hata türü sözleşmesi <see cref="CreateComponentHandler(OutboundTlsSettings)"/> ile
    /// aynıdır. Yönlendirme izlenmez.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="tls"/> ya da <paramref name="options"/> null.</exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// Seçenekler bileşen kanalı denetiminden geçmedi (<see cref="ValidateComponentOptions"/>).
    /// </exception>
    public HttpMessageHandler CreateComponentHandler(OutboundTlsSettings tls, OutboundHandlerOptions options)
    {
        ArgumentNullException.ThrowIfNull(tls);
        ArgumentNullException.ThrowIfNull(options);
        ValidateComponentOptions(options);
        var validator = new ComponentTlsValidator(tls);
        if (tls.ClientCertificateProvider is { } provider)
        {
            return CreateComponentGuardHandler(
                validator.Validate,
                // Null dönüş "sertifika yok" demektir; imza null'u öngörmez.
                (_, _, _, _, _) => provider()!,
                clientCertificateContext: null,
                options);
        }

        // K-030: bağlam bir kez kurulur ve handler'ın ömrü boyunca tutulur. SChannel kimlik bilgisi önbelleğinin budama
        // penceresi bağlantı başına zincir kurulumundan mikrosaniyelere iner (T-M6-DZ-13). Sertifika ve bağlam çağıranındır:
        // dispose edilmez, çünkü uçuştaki el sıkışma handler'dan uzun yaşayabilir (T-M5b-DZ-09, T-M6-DZ-05).
        var context = tls.FixedClientCertificate is { } certificate
            ? SslStreamCertificateContext.Create(certificate, additionalCertificates: null, offline: true)
            : null;
        return CreateComponentGuardHandler(validator.Validate, selectClientCertificate: null, context, options);
    }

    /// <summary>
    /// Yerel API kanalının handler'ını döndürür (K-037 (b); docs/mimari.md §7 "Yerel API kanalı"): konsol <c>/v1</c>'i
    /// yalnız bu kanalla, kontrol düzleminin bağlı yönetim dinleyicisine çağırır. Kanal kullanıcı hedefli handler'dan ve
    /// bileşen kanalından ayrıdır; yalnız Console çağırır (Architecture.Tests <c>OutboundGuardUsageTests</c>).
    /// </summary>
    /// <remarks>
    /// <list type="bullet">
    /// <item>Bağlantı yalnız hedefin uç noktasına kurulur; URI'deki ad çözülmez (DNS yok). Adres kuralı
    /// <see cref="LocalApiTarget"/>'tedir.</item>
    /// <item>Yönlendirme izlenmez (3xx olduğu gibi döner); vekil, çerez ve sıkıştırma çözme kapalıdır. Bağlantı süresi
    /// 5 sn, havuz ömrü 2 dk'dır; ayarlar sabittir. Bağlantı süresini yalnız testler değiştirir
    /// (<see cref="CreateLocalApiHandler(LocalApiTarget, LocalApiChannelTestOptions)"/>).</item>
    /// <item>İstek HTTP/1.1'dir: handler her isteğe sürüm 1.1 ve <see cref="HttpVersionPolicy.RequestVersionExact"/> yazar.
    /// Mutlak olmayan ya da şeması hedefinkinden farklı adresli istek bağlantı kurulmadan
    /// <see cref="InvalidOperationException"/> alır.</item>
    /// <item>HTTPS'te TLS 1.2/1.3'tür ve sunucu adı (SNI) <c>localhost</c>'tur. Güven yalnız pin'dir: zincir hatası ve ad
    /// uyuşmazlığı (<see cref="SslPolicyErrors.RemoteCertificateNameMismatch"/>) yok sayılır; sertifika gelmezse ya da pin'e
    /// uymazsa bağlantı reddedilir. Ara sertifika indirmesi ve iptal denetimi kapalıdır (K-018). TLS oturumu sürdürülmez:
    /// pin her yeni bağlantıda uygulanır.</item>
    /// <item>Hata türü: bağlantı ve TLS hataları <see cref="HttpRequestException"/>'dır; pin reddinde iç istisna
    /// <see cref="AuthenticationException"/>'dır.</item>
    /// </list>
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="target"/> null.</exception>
    public static HttpMessageHandler CreateLocalApiHandler(LocalApiTarget target) =>
        CreateLocalApiHandler(target, LocalApiConnectTimeout);

    /// <summary>
    /// Yerel API kanalının handler'ını test seçeneğiyle döndürür (mimari §5 ve §8.1 kural 5): başarı yolu yük altında TLS
    /// el sıkışmasının 5 sn'yi aşmamasına bağlanmaz. <paramref name="testOptions"/> null ise handler
    /// <see cref="CreateLocalApiHandler(LocalApiTarget)"/>'ınkiyle aynıdır. Değilse bağlantı süresi
    /// <see cref="LocalApiChannelTestOptions.ConnectTimeout"/>'tur; öteki her ayar aynıdır.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="target"/> null.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Bağlantı süresi 1–60 sn aralığının dışında; ileti değeri içermez.</exception>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public static HttpMessageHandler CreateLocalApiHandler(LocalApiTarget target, LocalApiChannelTestOptions? testOptions)
    {
        ArgumentNullException.ThrowIfNull(target);
        if (testOptions is null)
        {
            return CreateLocalApiHandler(target, LocalApiConnectTimeout);
        }

        // Aralık kullanıcı hedefli handler'ınkidir (OutboundHandlerOptions).
        ValidateConnectTimeout(testOptions.ConnectTimeout, nameof(testOptions));
        return CreateLocalApiHandler(target, testOptions.ConnectTimeout);
    }

    /// <summary>
    /// Bağlantı süresi verilen biçim; süreyi denetlemez. Test seçenekli genel biçim ve Core.Tests (InternalsVisibleTo)
    /// çağırır. Öteki her ayar genel biçimle aynıdır.
    /// </summary>
    internal static HttpMessageHandler CreateLocalApiHandler(LocalApiTarget target, TimeSpan connectTimeout)
    {
        ArgumentNullException.ThrowIfNull(target);
        var address = target.Address;
        var port = target.Port;
        var inner = CreateInnerHandler(
            (_, ct) => ConnectToAsync(ConnectableAddresses([address], Socket.OSSupportsIPv6), port, ct),
            new OutboundHandlerOptions
            {
                ConnectTimeout = connectTimeout,
                PooledConnectionLifetime = LocalApiPooledConnectionLifetime,
            });
        if (target.ServerCertificatePin is { } pin)
        {
            inner.SslOptions = new SslClientAuthenticationOptions
            {
                // SocketsHttpHandler bu değeri isteğin Host'undan gelen adla ezer; SNI'yi handler'ın Host başlığı belirler.
                TargetHost = LocalApiTlsHost,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                // SslStream geri çağrıdan önce kendi zincirini kurar; ağdan indirme guard'dan geçmezdi (K-018). Zincirin
                // sonucu kullanılmaz: güven pin'dir.
                CertificateChainPolicy = new X509ChainPolicy
                {
                    DisableCertificateDownloads = true,
                    RevocationMode = X509RevocationMode.NoCheck,
                },
                RemoteCertificateValidationCallback = (_, certificate, _, errors) => MatchesPin(pin, certificate, errors),

                // Pin zamanla değişir (emekli yaprak); sürdürülen oturum geri çağrıyı atlamasın.
                AllowTlsResume = false,
            };
        }

        return new LocalApiHandler(inner, target);
    }

    /// <summary>
    /// Yerel API kanalının sunucu sertifikası kararı: ad uyuşmazlığı ve zincir hatası yok sayılır, kanalın tek güven
    /// ölçütü pin'dir. Sertifika gelmediyse false'tur.
    /// </summary>
    internal static bool MatchesPin(
        Func<X509Certificate2, bool> pin, X509Certificate? certificate, SslPolicyErrors errors) =>
        (errors & SslPolicyErrors.RemoteCertificateNotAvailable) == 0
        && certificate is X509Certificate2 leaf
        && pin(leaf);

    /// <summary>
    /// Kontrol düzleminin iç CA sertifikasını <c>GET &lt;taban&gt;/internal/sync/v1/ca</c> ile çeker ve kayıt token'ındaki
    /// özetle doğrular (kubeadm "discovery token CA cert hash" düzeni). Kayıt, TLS'te kökün gönderilmesine dayanmaz.
    /// </summary>
    /// <remarks>
    /// Tek kullanımlık handler bileşen IP kuralıyla kurulur, yönlendirme izlemez ve metottan çıkmaz. İstemci sertifikası
    /// sunulmaz; sunucu sertifikası doğrulanmaz: bu kanalda secret taşınmaz ve güven pin'den gelir. SslStream'in kendi
    /// zincir kurulumu da ağdan sertifika indirmez. Toplam süre 30 sn'dir
    /// (<paramref name="timeProvider"/>). Gövde en çok <see cref="SyncProtocol.MaxCaCertificateBytes"/> bayt okunur ve
    /// tam olarak bir <c>CERTIFICATE</c> PEM bloğu içermelidir.
    /// </remarks>
    /// <param name="controlPlaneUrl">Kontrol düzleminin iç adresi; mutlak <c>https</c>. Yol, sorgu ve fragment kullanılmaz.</param>
    /// <param name="caSha256">Token'daki pin: CA sertifikası DER'inin SHA-256'sı (32 bayt).</param>
    /// <param name="timeProvider">Toplam süre sınırının saati.</param>
    /// <param name="cancellationToken">Çağıranın iptali.</param>
    /// <exception cref="ArgumentException">Adres mutlak https değil ya da özet 32 bayt değil.</exception>
    /// <exception cref="HttpRequestException">Bağlantı kurulamadı, guard reddetti ya da yanıt 200 değil.</exception>
    /// <exception cref="AuthenticationException">Gövde sınırı aşıyor, tek bir CERTIFICATE bloğu değil ya da pin'e uymuyor.</exception>
    /// <exception cref="OperationCanceledException">Toplam süre doldu ya da çağıran iptal etti.</exception>
    public Task<X509Certificate2> FetchPinnedRootAsync(
        Uri controlPlaneUrl, ReadOnlyMemory<byte> caSha256, TimeProvider timeProvider, CancellationToken cancellationToken) =>
        FetchPinnedRootAsync(controlPlaneUrl, caSha256, timeProvider, OutboundHandlerOptions.Default, cancellationToken);

    /// <summary>
    /// Kayıt token'ındaki pin'le doğrulanan CA sertifikasını, verilen bağlantı seçenekleriyle çeker (K-029). Pin, gövde
    /// sınırı, toplam süre (<see cref="CaFetchTimeout"/>, <paramref name="timeProvider"/> saatiyle), IP kuralı ve hata türü
    /// sözleşmesi dört parametreli biçimle aynıdır.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> null.</exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// Seçenekler bileşen kanalı denetiminden geçmedi (<see cref="ValidateComponentOptions"/>).
    /// </exception>
    public async Task<X509Certificate2> FetchPinnedRootAsync(
        Uri controlPlaneUrl, ReadOnlyMemory<byte> caSha256, TimeProvider timeProvider, OutboundHandlerOptions options,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(controlPlaneUrl);
        ArgumentNullException.ThrowIfNull(timeProvider);
        if (!controlPlaneUrl.IsAbsoluteUri
            || !string.Equals(controlPlaneUrl.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("The control plane URL must be an absolute https URL.", nameof(controlPlaneUrl));
        }

        if (caSha256.Length != SHA256.HashSizeInBytes)
        {
            throw new ArgumentException("The CA certificate digest must be 32 bytes.", nameof(caSha256));
        }

        ArgumentNullException.ThrowIfNull(options);
        ValidateComponentOptions(options);

        using var timeout = new CancellationTokenSource(CaFetchTimeout, timeProvider);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
        var token = linked.Token;

        using var invoker = new HttpMessageInvoker(
            CreateComponentGuardHandler(
                // Bilinçli: güven, gövdedeki sertifikanın pin'le karşılaştırılmasından gelir; bu kanalda secret yoktur.
                static (_, _, _, _) => true,
                static (_, _, _, _, _) => null!,
                clientCertificateContext: null,
                options),
            disposeHandler: true);
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(controlPlaneUrl, SyncProtocol.CaPath))
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
        };
        using var response = await invoker.SendAsync(request, token).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK)
        {
            throw new HttpRequestException(
                string.Create(CultureInfo.InvariantCulture,
                    $"The control plane CA request returned status code {(int)response.StatusCode}."),
                inner: null, response.StatusCode);
        }

        // Sınırın bir fazlası okunur: sınırı aşan gövde tamamı okunmadan tanınır.
        var body = new byte[SyncProtocol.MaxCaCertificateBytes + 1];
        var length = 0;
        var stream = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
        await using (stream.ConfigureAwait(false))
        {
            int read;
            while (length < body.Length
                   && (read = await stream.ReadAsync(body.AsMemory(length), token).ConfigureAwait(false)) > 0)
            {
                length += read;
            }
        }

        return ParsePinnedCertificate(body.AsSpan(0, length), caSha256.Span);
    }

    /// <summary>
    /// <c>ca</c> yanıt gövdesini doğrular: en çok <see cref="SyncProtocol.MaxCaCertificateBytes"/> bayt, tam olarak bir
    /// PEM bloğu, etiketi <c>CERTIFICATE</c>, DER'in SHA-256'sı pin'e sabit zamanlı eşit.
    /// </summary>
    /// <exception cref="AuthenticationException">Ölçütlerden biri sağlanmadı; mesaj sabittir.</exception>
    internal static X509Certificate2 ParsePinnedCertificate(ReadOnlySpan<byte> body, ReadOnlySpan<byte> caSha256)
    {
        if (body.Length > SyncProtocol.MaxCaCertificateBytes)
        {
            throw new AuthenticationException(CaMismatchMessage);
        }

        // DER pin'le karşılaştırılmadan sertifika olarak ayrıştırılmaz: güvenilmeyen ASN.1 yalnız pin'e uyarsa çözülür.
        Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
        if (!Pem.TryReadSingleCertificateDer(Encoding.UTF8.GetString(body), out var der)
            || SHA256.HashData(der, digest) != digest.Length
            || !CryptographicOperations.FixedTimeEquals(digest, caSha256))
        {
            throw new AuthenticationException(CaMismatchMessage);
        }

        try
        {
            return X509CertificateLoader.LoadCertificate(der);
        }
        catch (CryptographicException)
        {
            // Pin sertifika olmayan bir içeriğe aitse de sonuç aynı ret olur.
            throw new AuthenticationException(CaMismatchMessage);
        }
    }

    /// <summary>
    /// Yerel API kanalının pin'li hedef kuralı: adres (gömülü IPv4 indirgenerek) <see cref="AlwaysBlocked"/>'ta ve loopback
    /// değilse true. Bileşen kanalının daima engelli adımıyla aynıdır (meta, link-local, belirtilmemiş, çoklu yayın).
    /// </summary>
    internal static bool IsAlwaysBlockedExceptLoopback(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var normalized = Normalize(address);
        return IsInAny(AlwaysBlockedNetworks, normalized)
            && !LoopbackV4.Contains(normalized)
            && !LoopbackV6.Contains(normalized);
    }

    /// <summary>Gömülü IPv4'ü çıkarır; gömülü IPv4 taşımayan adresi aynen döndürür.</summary>
    internal static IPAddress Normalize(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return address;
        }

        Span<byte> bytes = stackalloc byte[16];
        address.TryWriteBytes(bytes, out _);

        // IPv4-eşlenmiş ::ffff:0:0/96
        if (!bytes[..10].ContainsAnyExcept((byte)0) && bytes[10] == 0xFF && bytes[11] == 0xFF)
        {
            return new IPAddress(bytes[12..]);
        }

        // IPv4-uyumlu ::/96; :: ve ::1 IPv6 olarak kalır.
        if (!bytes[..12].ContainsAnyExcept((byte)0))
        {
            return !bytes[12..15].ContainsAnyExcept((byte)0) && bytes[15] <= 1 ? address : new IPAddress(bytes[12..]);
        }

        // NAT64 64:ff9b::/96
        if (bytes[0] == 0x00 && bytes[1] == 0x64 && bytes[2] == 0xFF && bytes[3] == 0x9B
            && !bytes[4..12].ContainsAnyExcept((byte)0))
        {
            return new IPAddress(bytes[12..]);
        }

        // 6to4 2002::/16: IPv4 16–47. bitlerdedir.
        if (bytes[0] == 0x20 && bytes[1] == 0x02)
        {
            return new IPAddress(bytes.Slice(2, 4));
        }

        return address;
    }

    /// <summary>Host bir IP literal ise (köşeli parantezli IPv6 dahil) adresi verir; DNS çağrılmaz.</summary>
    internal static bool TryParseIpLiteral(string host, [NotNullWhen(true)] out IPAddress? address)
    {
        var span = host.AsSpan();
        if (span.Length > 2 && span[0] == '[' && span[^1] == ']')
        {
            span = span[1..^1];
        }

        return IPAddress.TryParse(span, out address);
    }

    private static bool IsInAny(IReadOnlyList<IPNetwork> networks, IPAddress address)
    {
        for (var i = 0; i < networks.Count; i++)
        {
            if (networks[i].Contains(address))
            {
                return true;
            }
        }

        return false;
    }

    // Guard'ın güvenli ayarları tek yerde: iki fabrika da buradan kurar. İç handler dışarı verilmez.
    private static SocketsHttpHandler CreateInnerHandler(
        Func<SocketsHttpConnectionContext, CancellationToken, ValueTask<Stream>> connect, OutboundHandlerOptions options) =>
        new SocketsHttpHandler()
        {
            ConnectCallback = connect,
            UseProxy = false,
            // Yönlendirme iç handler'da izlenseydi başlıklar yeni host'a giderdi; döngü OutboundGuardHandler'dadır.
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            UseCookies = false,
            ConnectTimeout = options.ConnectTimeout,
            PooledConnectionLifetime = options.PooledConnectionLifetime,
            // traceparent'ı gateway yönetir.
            ActivityHeadersPropagator = null,
            EnableMultipleHttp2Connections = true,
        };

    // İki fabrikanın ortak aralık denetimi. Mesajlar sabittir ve değeri içermez.
    private static void ValidateOptions(OutboundHandlerOptions options)
    {
        ValidateConnectTimeout(options.ConnectTimeout, nameof(options));

        // Sonsuz ömür (Timeout.InfiniteTimeSpan) de reddedilir: kural değişikliği havuzdaki bağlantılara yansımazdı.
        if (options.PooledConnectionLifetime < TimeSpan.Zero
            || options.PooledConnectionLifetime > OutboundHandlerOptions.MaxPooledConnectionLifetime)
        {
            throw new ArgumentOutOfRangeException(nameof(options),
                "Pooled connection lifetime must be between 0 and 2 minutes.");
        }

        if (options.MaxAutomaticRedirections is < 0 or > OutboundHandlerOptions.MaxRedirections)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Max automatic redirections must be between 0 and 20.");
        }

        // Paketin kendi sınırıdır; denetim, paketi kuran yoldan bağımsız olarak handler'ın sınırını da kapatır.
        if (options.Truststore is { Count: > CertificateBundle.MaxCertificates })
        {
            throw new ArgumentOutOfRangeException(nameof(options), "The truststore must hold at most 32 certificates.");
        }
    }

    // Bağlantı süresinin tek aralık denetimi (1–60 sn; M8 kabulü t3-2): seçenekli fabrikalar ve yerel API kanalının test
    // seçeneği. İleti sabittir ve değeri içermez.
    private static void ValidateConnectTimeout(TimeSpan connectTimeout, string paramName)
    {
        if (connectTimeout < OutboundHandlerOptions.MinConnectTimeout
            || connectTimeout > OutboundHandlerOptions.MaxConnectTimeout)
        {
            throw new ArgumentOutOfRangeException(paramName, "Connect timeout must be between 1 and 60 seconds.");
        }
    }

    /// <summary>
    /// Bileşen kanalının seçenek denetimi (6M2-1); bir izin listesidir. Önce kullanıcı hedefli handler'ın aralık denetimi
    /// uygulanır. Yönlendirme izlenmez: sayı 0 olmalıdır. Bağlantı süresi ve havuz ömrü dışındaki her alan (ör.
    /// <see cref="OutboundHandlerOptions.Truststore"/>) <see cref="OutboundHandlerOptions.Default"/>'taki değerinde
    /// olmalıdır: bu kanalda anlamı olmayan alan sessizce yok sayılmaz, ileride eklenecek alanlar da reddedilir.
    /// <see cref="CreateComponentHandler(OutboundTlsSettings, OutboundHandlerOptions)"/> ve beş parametreli
    /// <c>FetchPinnedRootAsync</c> bu denetimi kullanır; Agent onu kurulumda çağırır.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> null.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Seçenekler denetimden geçmedi; ileti sabittir ve değeri içermez.</exception>
    public static void ValidateComponentOptions(OutboundHandlerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ValidateOptions(options);
        if (options.MaxAutomaticRedirections != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "The component channel does not follow redirections.");
        }

        var defaults = OutboundHandlerOptions.Default;
        var allowedOnly = options with
        {
            ConnectTimeout = defaults.ConnectTimeout,
            PooledConnectionLifetime = defaults.PooledConnectionLifetime,
        };
        if (allowedOnly != defaults)
        {
            throw new ArgumentOutOfRangeException(nameof(options),
                "The component channel accepts only the connect timeout and the pooled connection lifetime.");
        }
    }

    // Bileşen kanalı: seçeneklerin süreleri, loopback açık IP kuralı, yönlendirme yok, yalnız https, TLS 1.2/1.3. İstemci
    // sertifikası ya seçim geri çağrısından ya da önceden kurulmuş bağlamdan gelir; ikisi birlikte verilmez.
    private OutboundGuardHandler CreateComponentGuardHandler(
        RemoteCertificateValidationCallback validateServer, LocalCertificateSelectionCallback? selectClientCertificate,
        SslStreamCertificateContext? clientCertificateContext, OutboundHandlerOptions options)
    {
        var inner = CreateInnerHandler((context, ct) => ConnectAsync(context, loopbackOpen: true, ct), options);
        inner.SslOptions = new SslClientAuthenticationOptions
        {
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            // Bağlamlı handler'da değer yalnız SslSessionsCache anahtarını ayırır (T-M9d-02). Aşağıdaki hata .NET 10.0.15 ve
            // öncesindedir; 10.0.16'da düzeldi (dotnet/runtime #136622) ve ayrım ikinci savunma olarak kalır. Windows katmanı
            // (SslStream.AcquireClientCredentials, StartMutualAuthAsAnonymous) önbelleği parmak iziyle arar; bulamazsa
            // parmak izini siler ama ClientCertificateContext'i silmez. Sertifikalı kimlik bilgisi böylece parmak izsiz
            // (sertifikasız) anahtarla önbelleğe girer ve sonraki sertifikasız bağlantılar (sabit null, ca, enroll, yerel
            // API) onu bulup sertifikayı sunar; sertifika bırakılınca el sıkışmaları düşer. Anahtarda yalnız "iptal
            // denetimi NoCheck değil" bilgisi vardır ve ürünün sertifikasız istemcileri NoCheck'tir. Bağlamlı bağlantı da bu
            // kaydı okumaz (arama parmak iziyledir); her bağlantı kendi kimlik bilgisini kurar. Sunucu zinciri bu değerle
            // kurulmaz: CertificateChainPolicy (NoCheck, indirme yok) önceliklidir. Windows'ta değer istemci kimlik
            // bilgisine yalnız OCSP stapling isteğini ekler (SCH_CRED_REVOCATION_CHECK_END_CERT, IGNORE_NO_REVOCATION_CHECK,
            // IGNORE_REVOCATION_OFFLINE); SCH_CRED_MANUAL_CRED_VALIDATION açık olduğu için SChannel zinciri doğrulamaz ve
            // ağdan bir şey indirmez. Linux'ta el sıkışmaya etkisi yoktur.
            CertificateRevocationCheckMode = clientCertificateContext is null
                ? X509RevocationMode.NoCheck
                : X509RevocationMode.Offline,
            // SslStream geri çağrıdan önce kendi zincirini kurar. İstemcideki varsayılan politika eksik issuer'ı yapraktaki
            // AIA adresinden indirir ve bu indirme guard'dan geçmez. Bu zincirin sonucu kullanılmaz; karar geri çağrıdadır.
            CertificateChainPolicy = new X509ChainPolicy
            {
                DisableCertificateDownloads = true,
                RevocationMode = X509RevocationMode.NoCheck,
            },
            RemoteCertificateValidationCallback = validateServer,
            LocalCertificateSelectionCallback = selectClientCertificate,
            ClientCertificateContext = clientCertificateContext,

            // Yeni bağlantı eski TLS oturumunu sürdürmez (6bM3-5): yenilemeden ya da grace renew'dan sonra sunucu yeni
            // sertifikayı görür; sertifikasız ca/enroll bağlantısı sertifikalı oturumu devralmaz. Bağlantılar az ve uzun
            // ömürlüdür; tam el sıkışmanın maliyeti önemsizdir.
            AllowTlsResume = false,
        };
        return new OutboundGuardHandler(inner, maxAutomaticRedirections: 0, requireHttps: true);
    }

    private OutboundRules CurrentRules() =>
        _rules() ?? throw new InvalidOperationException("Outbound rules are not available.");

    private OutboundDecision Decide(IPAddress address, bool loopbackOpen) =>
        Evaluate(address, Normalize(address), CurrentRules(), loopbackOpen) is { } reason
            ? new OutboundDecision(false, reason)
            : new OutboundDecision(true, null);

    // null: izinli. normalized, original'in Normalize sonucudur. loopbackOpen yalnız daima engelli adımını etkiler.
    private static OutboundBlockReason? Evaluate(
        IPAddress original, IPAddress normalized, OutboundRules rules, bool loopbackOpen)
    {
        if (IsInAny(AlwaysBlockedNetworks, normalized)
            && !(loopbackOpen && (LoopbackV4.Contains(normalized) || LoopbackV6.Contains(normalized))))
        {
            return OutboundBlockReason.AlwaysBlocked;
        }

        // Fail-closed: deny iki biçimden birinde eşleşirse yeter; 2002::/16 ya da ::/0 gibi IPv6 aralıkları
        // gömülü IPv4 taşıyan adreslerde de etkili olur.
        if (IsInAny(rules.Deny, normalized) || IsInAny(rules.Deny, original))
        {
            return OutboundBlockReason.Denied;
        }

        // Allow yalnız indirgenmiş adrese uygulanır: 64:ff9b::/96 gibi bir girdi gömülü IPv4'ü açmaz.
        if (rules.Allow.Count > 0 && !IsInAny(rules.Allow, normalized))
        {
            return OutboundBlockReason.NotAllowed;
        }

        return null;
    }

    private async ValueTask<Stream> ConnectAsync(
        SocketsHttpConnectionContext context, bool loopbackOpen, CancellationToken cancellationToken)
    {
        var host = context.DnsEndPoint.Host;
        var port = context.DnsEndPoint.Port;

        IPAddress[] addresses = TryParseIpLiteral(host, out var literal)
            ? [literal]
            : await _dnsResolver.ResolveAsync(host, cancellationToken).ConfigureAwait(false);
        if (addresses is null || addresses.Length == 0)
        {
            throw new HttpRequestException(HttpRequestError.NameResolutionError,
                $"No addresses were resolved for host '{host}'.");
        }

        // Fail-closed: adreslerden biri bile engelliyse hiçbirine bağlanılmaz. Kurallar bağlantı başına bir kez
        // okunur; tüm adresler aynı kural kümesiyle denetlenir.
        var rules = CurrentRules();
        foreach (var address in addresses)
        {
            if (Evaluate(address, Normalize(address), rules, loopbackOpen) is { } reason)
            {
                throw new OutboundBlockedException(host, address, reason);
            }
        }

        // Bağlantı indirgenmiş adrese değil, DNS'in döndürdüğü adrese kurulur: NAT64 adresi IPv6-only ağda
        // yalnız IPv6 biçimiyle erişilebilir. Tek istisna IPv6 yığını olmayan makinedeki IPv4-eşlenmiş adrestir; onun
        // IPv4 biçimi yukarıda denetlenen indirgenmiş adresin kendisidir.
        return await ConnectToAsync(ConnectableAddresses(addresses, Socket.OSSupportsIPv6), port, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// IPv6 yığını olmayan makinede soket yalnız IPv4'tür ve IPv6 uç noktası bağlantı döngüsünü
    /// <see cref="SocketException"/> dışı bir istisnayla kırardı. Yığın varsa dizi olduğu gibi döner. Yoksa IPv4 adres
    /// kalır, IPv4-eşlenmiş adres IPv4'e indirgenir, diğer IPv6 adresler (NAT64 dahil) atılır; sıra korunur.
    /// </summary>
    /// <exception cref="SocketException">Bağlanılabilir adres kalmadı (<see cref="SocketError.AddressFamilyNotSupported"/>).</exception>
    internal static IPAddress[] ConnectableAddresses(IPAddress[] addresses, bool osSupportsIPv6)
    {
        if (osSupportsIPv6)
        {
            return addresses;
        }

        var count = 0;
        foreach (var address in addresses)
        {
            if (address.AddressFamily == AddressFamily.InterNetwork || address.IsIPv4MappedToIPv6)
            {
                count++;
            }
        }

        // SocketsHttpHandler bunu HttpRequestException(ConnectionError) olarak sarar.
        if (count == 0)
        {
            throw new SocketException((int)SocketError.AddressFamilyNotSupported);
        }

        var connectable = new IPAddress[count];
        var next = 0;
        foreach (var address in addresses)
        {
            if (address.AddressFamily == AddressFamily.InterNetwork)
            {
                connectable[next++] = address;
            }
            else if (address.IsIPv4MappedToIPv6)
            {
                connectable[next++] = address.MapToIPv4();
            }
        }

        return connectable;
    }

    /// <summary>Adresleri sırayla dener; bağlanan ilk adresin akışını döndürür. Son adresin hatası çağırana taşınır.</summary>
    internal static async ValueTask<Stream> ConnectToAsync(
        IPAddress[] addresses, int port, CancellationToken cancellationToken)
    {
        for (var i = 0; i < addresses.Length; i++)
        {
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(new IPEndPoint(addresses[i], port), cancellationToken).ConfigureAwait(false);

                // Uç nokta burada okunur ve .NET onu sokette önbelleğe alır. .NET 10'da HttpConnectionPool uç noktayı
                // geri çağrının sarma bloğunun dışında okur; Linux'ta RST almış sokette getpeername ENOTCONN döner ve
                // hata sarılmamış SocketException olarak çıkardı. Okuma geri çağrının içinde olduğu için hatayı
                // SocketsHttpHandler HttpRequestException(HttpRequestError.ConnectionError) olarak sarar.
                _ = socket.RemoteEndPoint;
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (SocketException) when (i < addresses.Length - 1)
            {
                socket.Dispose();
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        throw new UnreachableException();
    }

    /// <summary>
    /// <see cref="CreateLocalApiHandler"/>'ın döndürdüğü handler. İç <see cref="SocketsHttpHandler"/> dışarıya açılmaz.
    /// Her isteğe HTTP/1.1 ve <see cref="HttpVersionPolicy.RequestVersionExact"/> yazar; şeması hedefinkinden farklı istek
    /// bağlantı kurulmadan reddedilir. HTTPS'te Host başlığı <c>localhost:&lt;port&gt;</c>'tur: SocketsHttpHandler SNI'yi
    /// isteğin Host'undan alır, <see cref="SslClientAuthenticationOptions.TargetHost"/>'u değil. Kontrol düzleminin yönetim
    /// dinleyicisi <c>localhost</c>'u daima kabul eder.
    /// </summary>
    internal sealed class LocalApiHandler : HttpMessageHandler
    {
        internal const string SchemeMismatchMessage =
            "Local API requests must use an absolute URI with the target's scheme.";

        private readonly HttpMessageInvoker _invoker;
        private readonly string _scheme;
        private readonly string? _host;

        internal LocalApiHandler(SocketsHttpHandler innerHandler, LocalApiTarget target)
        {
            InnerHandler = innerHandler;
            _scheme = target.Https ? Uri.UriSchemeHttps : Uri.UriSchemeHttp;
            _host = target.Https
                ? string.Create(CultureInfo.InvariantCulture, $"{LocalApiTlsHost}:{target.Port}")
                : null;
            _invoker = new HttpMessageInvoker(innerHandler, disposeHandler: true);
        }

        /// <summary>Yalnız testler içindir (InternalsVisibleTo).</summary>
        internal SocketsHttpHandler InnerHandler { get; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(request);
            if (request.RequestUri is not { IsAbsoluteUri: true } uri
                || !string.Equals(uri.Scheme, _scheme, StringComparison.OrdinalIgnoreCase))
            {
                return Task.FromException<HttpResponseMessage>(new InvalidOperationException(SchemeMismatchMessage));
            }

            request.Version = HttpVersion.Version11;
            request.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
            if (_host is not null)
            {
                request.Headers.Host = _host;
            }

            return _invoker.SendAsync(request, cancellationToken);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _invoker.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
