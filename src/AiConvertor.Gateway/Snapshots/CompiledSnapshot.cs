using System.Collections.ObjectModel;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Text.RegularExpressions;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Net;
using AiConvertor.Core.Outbound;
using AiConvertor.Core.Security;
using AiConvertor.Core.Sync;
using AiConvertor.Gateway.Forwarding;
using AiConvertor.Gateway.Policies;
using AiConvertor.Gateway.Routing;
using AiConvertor.Gateway.Tls;
using AiConvertor.Gateway.Upstreams;

namespace AiConvertor.Gateway.Snapshots;

/// <summary>
/// Doğrulanmış bir snapshot'ın istek yoluna hazır hali (MR-2, MR-14). Değişmez veriyi, dengeleyici sayaçlarını ve
/// politika örneklerini taşır; bunlar her takasta yeniden kurulur. Takastan etkilenmemesi gereken çalışma durumu
/// (sayaçlar, eşzamanlılık, hedef sağlığı ve devre kesici, bulkhead ve retry bütçesi, bağlantı profillerinin istemcileri)
/// burada değil, süreç geneli depolarda tutulur; derleme o depolardaki nesnelere ya da anahtarlara
/// (<see cref="UpstreamRuntime.ClientKey"/>) başvurur. Sunucu TLS bağlamı derlemede, takastan önce kurulur; sertifika
/// rotasyonu böylece snapshot takasıyla aynı atomik adımdır (K-031 (e)). Upstream istemci kimlikleri de derlemede kurulur
/// (K-041 (d)).
/// </summary>
internal sealed class CompiledSnapshot
{
    /// <summary>Sunucu bağlamı kurulamadığında dönen hatanın yolu.</summary>
    internal const string ServerCertificatePath = "$.environment.tls.server_certificate";

    /// <summary>Sunucu bağlamı kurulamadığında dönen hatanın sabit iletisi.</summary>
    internal const string ServerCertificateFailedMessage = "Server certificate could not be prepared.";

    /// <summary>Upstream istemci kimliği kurulamadığında dönen hatanın sabit iletisi.</summary>
    internal const string ClientCertificateFailedMessage = "Client certificate could not be prepared.";

    /// <summary>Sticky imza anahtarı okunamadığında dönen hatanın sabit iletisi; anahtar ve değişken adı taşımaz.</summary>
    internal const string StickySigningKeyFailedMessage = "Sticky session signing key could not be read.";

    private static readonly IReadOnlyDictionary<string, CertificateBundle> NoBundles =
        ReadOnlyDictionary<string, CertificateBundle>.Empty;

    private static readonly IReadOnlyDictionary<string, Regex> NoPatterns = ReadOnlyDictionary<string, Regex>.Empty;

    private CompiledSnapshot(
        long revision,
        string environmentName,
        RouteTable<CompiledRoute> routes,
        IReadOnlyDictionary<string, Regex> regexPatterns,
        IReadOnlyList<UpstreamRuntime> upstreams,
        ForwardingSettings forwarding,
        OutboundRules outboundRules,
        ErrorTemplateSet errorTemplates,
        IReadOnlyDictionary<string, CertificateBundle> truststores,
        IReadOnlyDictionary<string, CertificateBundle> keystoreChains,
        SslStreamCertificateContext? serverCertificateContext,
        ClientCertificateMode clientCertificateMode,
        bool hasRawPathRoutes)
    {
        Revision = revision;
        EnvironmentName = environmentName;
        Identity = new SnapshotIdentity(environmentName, revision);
        Routes = routes;
        RegexPatterns = regexPatterns;
        Upstreams = upstreams;
        Forwarding = forwarding;
        OutboundRules = outboundRules;
        ErrorTemplates = errorTemplates;
        Truststores = truststores;
        KeystoreChains = keystoreChains;
        ServerCertificateContext = serverCertificateContext;
        ClientCertificateMode = clientCertificateMode;
        HasRawPathRoutes = hasRawPathRoutes;
    }

    public long Revision { get; }

    /// <summary>
    /// Snapshot'ın ortamının adı (<c>environment.name</c>). Etkinleştirme, (ortam, revizyon) çifti etkin olanla aynıysa
    /// yeniden derlemez; başka ortamın aynı numaralı revizyonu uygulanır (MR-4).
    /// </summary>
    public string EnvironmentName { get; }

    /// <summary>
    /// Snapshot'ın (ortam, revizyon) çifti; derlemede bir kez kurulur. <see cref="GatewaySnapshotActivator.Active"/> onu
    /// döner; okuma ayırma yapmaz. Agent ve yerel kimlik kümesi kaynağı etkin ortamı buradan okur. Kimlik politikaları
    /// ortamı istek başına okumaz: derlemede <c>PolicyCreateContext.Environment</c> ile alır (SPI 1.5).
    /// </summary>
    internal SnapshotIdentity Identity { get; }

    public RouteTable<CompiledRoute> Routes { get; }

    /// <summary>
    /// En az bir proxy <c>raw_path: true</c> taşıyor (K-042 (k)). False iken kodlanmış ayırıcı ya da yol parametresi taşıyan
    /// istek rota tablosuna ulaşmadan reddedilir.
    /// </summary>
    public bool HasRawPathRoutes { get; }

    /// <summary>
    /// Regex rotalarının tam desen metni (<c>^(?:yol)$</c>) → derlenmiş örnek, ordinal; regex rotası yoksa boş. Sonraki
    /// etkinleştirme aynı metnin örneğini yeniden derlemez (<see cref="RoutePatterns.Create"/>; K-020/K-021 eki, M9c planı
    /// ONAY-2). Yalnız bu snapshot'ın desenlerini tutar: ek bellek etkin snapshot'la sınırlıdır.
    /// </summary>
    internal IReadOnlyDictionary<string, Regex> RegexPatterns { get; }

    /// <summary>Proxy başına bir upstream çalışma nesnesi, snapshot'taki proxy sırasıyla.</summary>
    public IReadOnlyList<UpstreamRuntime> Upstreams { get; }

    /// <summary>Ortamın istemci bilgisi ayarları (FR-4.7): güvenilir proxy'ler, başlık modu, izinli host listesi.</summary>
    public ForwardingSettings Forwarding { get; }

    public IReadOnlyList<IPNetwork> TrustedProxies => Forwarding.TrustedProxies;

    public OutboundRules OutboundRules { get; }

    /// <summary>Sistem geneli hata şablonu seti; rota bulunamayan hatalarda kullanılır.</summary>
    public ErrorTemplateSet ErrorTemplates { get; }

    /// <summary>
    /// Ortamın truststore'ları (<c>environment.tls.truststores</c>): ad → değer eşitlikli paket, ordinal; yoksa boş.
    /// Upstream'ler (<c>connection.truststore</c>) buradan alır. Politikalar (<c>PolicyCreateContext.Truststores</c>)
    /// paketlerin dizilerini değil, derleme başına kurulan DER kopyalarını alır (<see cref="PolicyCompiler.TryCreate"/>).
    /// </summary>
    public IReadOnlyDictionary<string, CertificateBundle> Truststores { get; }

    /// <summary>
    /// Keystore'ların zincirleri (<c>certificate_chain</c>; ilki yaprak): ad → paket, ordinal; yoksa boş. Özel anahtar
    /// taşınmaz; süre izleyicisi (<see cref="TlsCertificateMonitor"/>) kullanır.
    /// </summary>
    public IReadOnlyDictionary<string, CertificateBundle> KeystoreChains { get; }

    /// <summary>
    /// HTTPS dinleyicisinin hazır, çevrimdışı sunucu bağlamı (<c>server_certificate</c>); atanmamışsa null. Özel anahtar
    /// PEM'i taşınmaz; bağlamın ömrü <see cref="ServerTlsIdentity"/>'nindir.
    /// </summary>
    public SslStreamCertificateContext? ServerCertificateContext { get; }

    /// <summary>HTTPS dinleyicisinin istemci sertifikası kipi (<c>client_certificate_mode</c>); yoksa none.</summary>
    public ClientCertificateMode ClientCertificateMode { get; }

    /// <summary>
    /// Politika fabrikası olmadan derler: politika taşıyan snapshot <c>unknown_policy_type</c> ile reddedilir.
    /// </summary>
    public static bool TryCompile(
        ConfigSnapshot snapshot,
        [NotNullWhen(true)] out CompiledSnapshot? compiled,
        out IReadOnlyList<ConfigError> errors) =>
        TryCompile(snapshot, PolicyRegistry.Empty, out compiled, out errors);

    /// <summary>
    /// Hedef durumlarını yalıtılmış yeni bir kayıtla derler: sağlık, dışlama ve devre durumu takası atlatmaz. Yalnız
    /// testler; üretim DI'daki <see cref="UpstreamStateRegistry"/>'yi veren aşırı yüklemeyi kullanır.
    /// </summary>
    public static bool TryCompile(
        ConfigSnapshot snapshot,
        PolicyRegistry policies,
        [NotNullWhen(true)] out CompiledSnapshot? compiled,
        out IReadOnlyList<ConfigError> errors) =>
        TryCompile(snapshot, policies, new UpstreamStateRegistry(), out compiled, out errors);

    /// <summary>
    /// Sunucu kimliği ve istemci kimliği kaydı olmadan derler: <c>server_certificate</c> ya da
    /// <c>client_certificate</c> taşıyan snapshot <c>snapshot_compile_failed</c> ile reddedilir.
    /// </summary>
    public static bool TryCompile(
        ConfigSnapshot snapshot,
        PolicyRegistry policies,
        UpstreamStateRegistry upstreamStates,
        [NotNullWhen(true)] out CompiledSnapshot? compiled,
        out IReadOnlyList<ConfigError> errors) =>
        TryCompile(snapshot, policies, upstreamStates, serverTls: null, out compiled, out errors);

    /// <summary>
    /// Snapshot'ı şu sırayla derler: <c>${VAR}</c> çözümü, Core doğrulaması, fabrika doğrulaması, politika örneklerinin
    /// kurulması, upstream istemci kimlikleri, upstream'ler ve son adım olarak sunucu TLS bağlamı. Bir aşama hata verirse
    /// sonrakiler çalışmaz, hatalar döner ve false verilir (fail-closed); fabrika doğrulaması hatalıysa hiçbir örnek
    /// kurulmaz. Başarıda <paramref name="errors"/> boştur. Fabrika istisnaları <c>snapshot_compile_failed</c> hatasına
    /// çevrilir; doğrulanmış girdide başka istisna beklenmez, beklenmeyen bir istisna çağırana taşınır. Hedef durumları
    /// <paramref name="upstreamStates"/>'ten alınır; kayda yalnız doğrulanmış snapshot'ın anahtarları eklenir ve takas
    /// edilmeyen derlemenin anahtarları sonraki takasta silinir.
    /// </summary>
    /// <param name="serverTls">
    /// <c>server_certificate</c> varsa bağlamı kuran ya da yeniden veren kimlik. Bağlam kurulamazsa ya da kimlik null ise
    /// derleme <c>snapshot_compile_failed</c> (<see cref="ServerCertificatePath"/>) ile durur ve takas yapılmaz.
    /// </param>
    /// <param name="reusablePatterns">
    /// Etkin snapshot'ın <see cref="RegexPatterns"/>'i; yoksa null. Aynı tam desen metnindeki regex rotası o örneği
    /// kullanır ve derlenmez. Doğrulama bundan bağımsızdır: geçersiz desen yine Core doğrulamasında reddedilir.
    /// </param>
    /// <param name="clientIdentities">
    /// <c>connection.client_certificate</c>'in kimliğini kuran ya da yeniden veren kayıt. Kimlik kurulamazsa ya da kayıt
    /// null ise derleme o alanın yolunda <c>snapshot_compile_failed</c> ile durur ve takas yapılmaz.
    /// </param>
    public static bool TryCompile(
        ConfigSnapshot snapshot,
        PolicyRegistry policies,
        UpstreamStateRegistry upstreamStates,
        ServerTlsIdentity? serverTls,
        [NotNullWhen(true)] out CompiledSnapshot? compiled,
        out IReadOnlyList<ConfigError> errors,
        IReadOnlyDictionary<string, Regex>? reusablePatterns = null,
        UpstreamClientIdentities? clientIdentities = null) =>
        TryCompile(snapshot, policies, upstreamStates, serverTls, out compiled, out errors, reusablePatterns,
            clientIdentities, out _);

    /// <summary>
    /// Aynı derleme; başarıda <paramref name="resolvedSnapshot"/> değişkenleri çözülmüş ve doğrulanmış snapshot'tır,
    /// başarısızlıkta null'dır. Derlenmiş snapshot onu tutmaz: çözülmüş değerler secret taşıyabilir ve başvuru, etkin
    /// revizyon boyunca ikinci bir yapılandırma kopyasını bellekte bırakırdı (K-040 (i)).
    /// </summary>
    internal static bool TryCompile(
        ConfigSnapshot snapshot,
        PolicyRegistry policies,
        UpstreamStateRegistry upstreamStates,
        ServerTlsIdentity? serverTls,
        [NotNullWhen(true)] out CompiledSnapshot? compiled,
        out IReadOnlyList<ConfigError> errors,
        IReadOnlyDictionary<string, Regex>? reusablePatterns,
        UpstreamClientIdentities? clientIdentities,
        [NotNullWhen(true)] out ConfigSnapshot? resolvedSnapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(policies);
        ArgumentNullException.ThrowIfNull(upstreamStates);
        compiled = null;
        resolvedSnapshot = null;

        // İlk üç aşama kontrol düzlemiyle ortak Core hattıdır (K-020); kurulum Gateway'dedir.
        if (!SnapshotCheck.TryValidate(snapshot, policies.GetValidator, out var resolved, out errors))
        {
            return false;
        }

        var tlsSettings = resolved.Environment.Tls;
        var truststores = ParseBundles(tlsSettings?.Truststores, CertificateBundle.MaxCertificates);
        var keystoreChains = tlsSettings is null
            ? NoBundles
            : ParseBundles(ChainPems(tlsSettings), ServerCertificateMaterial.MaxChainCertificates);
        if (!PolicyCompiler.TryCreate(resolved, policies, truststores, out var levels, out var error))
        {
            errors = [error];
            return false;
        }

        // Sonraki bir adım düşerse kurulan kimlikler kayıtta bekler: aynı malzemenin sonraki derlemesi onları kullanır, ilk
        // takas kullanılmayanı emekli eder.
        if (!TryPrepareClientIdentities(resolved, clientIdentities, out var identities, out error))
        {
            errors = [error];
            return false;
        }

        var environment = resolved.Environment;
        var forwarding = new ForwardingSettings(ParseNetworks(environment.TrustedProxies), environment.ForwardedHeader,
            environment.TrustedForwardedHosts);
        var outboundRules = new OutboundRules(
            ParseNetworks(environment.Outbound.Allow), ParseNetworks(environment.Outbound.Deny));
        var errorTemplates = ErrorTemplateSet.Create(resolved.ErrorTemplates);

        // Tanım sırası proxy, endpoint ve taban yolu sırasıdır: farklı proxy'lerin eşit öncelikli tanımlarında snapshot'ta
        // önce gelen kazanır.
        var definitions = new List<RouteDefinition<CompiledRoute>>();
        var patterns = new Dictionary<string, Regex>(StringComparer.Ordinal);
        var upstreams = new UpstreamRuntime[resolved.Proxies.Count];
        for (var i = 0; i < resolved.Proxies.Count; i++)
        {
            var proxy = resolved.Proxies[i];

            // Anahtarın varlığını ve uzunluğunu Core doğrulaması denetler; yine de okunamazsa çerezsiz upstream kurulmaz
            // (fail-closed).
            string? signingKey = null;
            if (proxy.Upstream.StickySession is { Type: not StickySessionType.IpHash } sticky
                && !SecretReferences.TryGetStickySigningKey(resolved, sticky, out signingKey))
            {
                errors = [new ConfigError(
                    string.Create(CultureInfo.InvariantCulture,
                        $"$.proxies[{i}].upstream.sticky_session.signing_key"),
                    ConfigErrorCodes.SnapshotCompileFailed, StickySigningKeyFailedMessage)];
                return false;
            }

            // Proxy başına tek dengeleyici, sticky çerezi ve şablon seti: endpoint'ler hedef sırasını paylaşır. Kendi
            // politikası olmayan endpoint'ler proxy zincirini paylaşır.
            var upstream = UpstreamRuntime.Create(environment.Name, proxy.Id, proxy.Upstream, upstreamStates,
                truststores, clientIdentities: identities, stickySigningKey: signingKey);
            upstreams[i] = upstream;
            var proxyTemplates = ErrorTemplateSet.Create(proxy.ErrorTemplates, errorTemplates);
            var proxyChain = PolicyChain.Create(levels[i].Proxy, []);
            TimeSpan? deadline = proxy.DeadlineSeconds is { } seconds ? TimeSpan.FromSeconds(seconds) : null;
            TimeSpan? streamIdleTimeout = proxy.Upstream.Connection?.StreamIdleTimeoutSeconds is { } idleSeconds
                ? TimeSpan.FromSeconds(idleSeconds)
                : null;
            var errorCondition = ErrorCondition.Create(proxy.ErrorHandling);
            var basePaths = EndpointRoute.BasePaths(proxy);
            var hosts = proxy.ClientRoute?.Hosts ?? [];
            var headers = proxy.ClientRoute?.Headers ?? [];
            for (var k = 0; k < proxy.Endpoints.Count; k++)
            {
                var endpoint = proxy.Endpoints[k];
                var endpointLevel = levels[i].Endpoints[k];
                var chain = endpointLevel.Count == 0 ? proxyChain : PolicyChain.Create(levels[i].Proxy, endpointLevel);
                var timeout = TimeSpan.FromSeconds(endpoint.TimeoutSeconds ?? proxy.TimeoutSeconds);

                // Zincir ve upstream paylaşılır: hız sınırı, kota ve devre durumu taban yoluna göre bölünmez.
                foreach (var basePath in basePaths)
                {
                    var route = new CompiledRoute(proxy.Id, basePath, resolved.Revision, timeout, upstream, chain,
                        proxyTemplates, proxy.Name, deadline, errorCondition, streamIdleTimeout, proxy.RawPath,
                        proxy.Upstream.QueryEncoding);
                    definitions.Add(RoutePatterns.Create(basePath, endpoint, route, reusablePatterns, patterns) with
                    {
                        Hosts = hosts,
                        Headers = headers,
                    });
                }
            }
        }

        // Son adım: bağlam kurulduktan sonra derleme başarısız olamaz. Kurulan bağlam ya bu snapshot'la etkinleşir ya da
        // kimlik onu sonraki takasta emekliye ayırır. Bu adımın kendisi düşebilir; yukarıda hazırlanan upstream istemci
        // kimlikleri o durumda kayıtta beklemede kalır.
        SslStreamCertificateContext? serverContext = null;
        if (tlsSettings?.ServerCertificate is { } serverKeystore
            && !TryPrepareServer(resolved, tlsSettings, serverKeystore, serverTls, out serverContext))
        {
            errors = [new ConfigError(ServerCertificatePath, ConfigErrorCodes.SnapshotCompileFailed,
                ServerCertificateFailedMessage)];
            return false;
        }

        compiled = new CompiledSnapshot(
            resolved.Revision, environment.Name, RouteTable<CompiledRoute>.Build(definitions),
            patterns.Count == 0 ? NoPatterns : new ReadOnlyDictionary<string, Regex>(patterns),
            Array.AsReadOnly(upstreams), forwarding, outboundRules, errorTemplates, truststores, keystoreChains,
            serverContext, tlsSettings?.ClientCertificateMode ?? ClientCertificateMode.None,
            hasRawPathRoutes: resolved.Proxies.Any(proxy => proxy.RawPath));
        resolvedSnapshot = resolved;
        return true;
    }

    private static Dictionary<string, string> ChainPems(TlsSettings tls)
    {
        var pems = new Dictionary<string, string>(tls.Keystores.Count, StringComparer.Ordinal);
        foreach (var (name, keystore) in tls.Keystores)
        {
            pems.Add(name, keystore.CertificateChain);
        }

        return pems;
    }

    // Değerler doğrulanmış PEM paketleridir; okunamazsa iki kural arasında ayrışma vardır. Sınır snapshot doğrulamasının
    // sınırıdır (zincir 8, truststore 32). Sıra ordinal ad sırasıdır.
    private static IReadOnlyDictionary<string, CertificateBundle> ParseBundles(IReadOnlyDictionary<string, string>? pems,
        int maxCertificates)
    {
        if (pems is null || pems.Count == 0)
        {
            return NoBundles;
        }

        var bundles = new Dictionary<string, CertificateBundle>(pems.Count, StringComparer.Ordinal);
        foreach (var (name, pem) in pems.OrderBy(pair => pair.Key, StringComparer.Ordinal))
        {
            if (!CertificateBundle.TryParse(pem, maxCertificates, out var bundle))
            {
                throw new InvalidOperationException("A validated certificate bundle could not be parsed.");
            }

            bundles.Add(name, bundle);
        }

        return new ReadOnlyDictionary<string, CertificateBundle>(bundles);
    }

    // Keystore'un anahtarı değişkende durur (K-031 (b)): alan tek bir ${AD} başvurusudur ve yerinde çözülmez. Şekli ve
    // değişkenin varlığını Core doğrulaması denetler; yine de bulunamazsa kurulum yapılmaz (fail-closed).
    private static bool TryPrepareServer(ConfigSnapshot resolved, TlsSettings tls, string keystoreName,
        ServerTlsIdentity? serverTls, [NotNullWhen(true)] out SslStreamCertificateContext? context)
    {
        context = null;
        if (serverTls is null
            || !tls.Keystores.TryGetValue(keystoreName, out var keystore)
            || !SecretReferences.TryGetPrivateKeyPem(resolved, keystoreName, out var privateKeyPem))
        {
            return false;
        }

        return serverTls.TryPrepare(keystore.CertificateChain, privateKeyPem, resolved.Revision,
            resolved.Environment.Name, out context);
    }

    // Keystore adı → kimlik, ordinal. Aynı keystore'u anan proxy'ler tek kimliği paylaşır; hata ilk anan proxy'nin
    // yolundadır.
    private static bool TryPrepareClientIdentities(ConfigSnapshot resolved, UpstreamClientIdentities? registry,
        out Dictionary<string, OutboundClientIdentity> identities, [NotNullWhen(false)] out ConfigError? error)
    {
        identities = new Dictionary<string, OutboundClientIdentity>(StringComparer.Ordinal);
        for (var i = 0; i < resolved.Proxies.Count; i++)
        {
            if (resolved.Proxies[i].Upstream.Connection?.ClientCertificate is not { } keystoreName
                || identities.ContainsKey(keystoreName))
            {
                continue;
            }

            if (registry is null
                || resolved.Environment.Tls is not { } tls
                || !tls.Keystores.TryGetValue(keystoreName, out var keystore)
                || !SecretReferences.TryGetPrivateKeyPem(resolved, keystoreName, out var privateKeyPem)
                || !registry.TryPrepare(keystore.CertificateChain, privateKeyPem, resolved.Revision,
                    resolved.Environment.Name, out var identity))
            {
                error = new ConfigError(
                    string.Create(CultureInfo.InvariantCulture, $"$.proxies[{i}].upstream.connection.client_certificate"),
                    ConfigErrorCodes.SnapshotCompileFailed, ClientCertificateFailedMessage);
                return false;
            }

            identities.Add(keystoreName, identity);
        }

        error = null;
        return true;
    }

    private static IReadOnlyList<IPNetwork> ParseNetworks(IReadOnlyList<string> entries)
    {
        var networks = new IPNetwork[entries.Count];
        for (var i = 0; i < networks.Length; i++)
        {
            if (!CidrParser.TryParse(entries[i], out networks[i]))
            {
                // Doğrulayıcı aynı ayrıştırıcıyı kullanır; buraya ulaşmak iki kural arasında ayrışma demektir.
                throw new InvalidOperationException("A validated CIDR entry could not be parsed.");
            }
        }

        return Array.AsReadOnly(networks);
    }
}
