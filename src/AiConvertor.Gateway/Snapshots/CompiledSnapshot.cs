using System.Collections.ObjectModel;
using System.Diagnostics.CodeAnalysis;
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
/// rotasyonu böylece snapshot takasıyla aynı atomik adımdır (K-031 (e)).
/// </summary>
internal sealed class CompiledSnapshot
{
    /// <summary>Sunucu bağlamı kurulamadığında dönen hatanın yolu.</summary>
    internal const string ServerCertificatePath = "$.environment.tls.server_certificate";

    /// <summary>Sunucu bağlamı kurulamadığında dönen hatanın sabit iletisi.</summary>
    internal const string ServerCertificateFailedMessage = "Server certificate could not be prepared.";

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
        ClientCertificateMode clientCertificateMode)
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
    /// Sunucu kimliği olmadan derler: <c>server_certificate</c> taşıyan snapshot <c>snapshot_compile_failed</c> ile
    /// reddedilir.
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
    /// kurulması, upstream'ler ve son adım olarak sunucu TLS bağlamı. Bir aşama hata verirse sonrakiler çalışmaz, hatalar
    /// döner ve false verilir (fail-closed); fabrika doğrulaması hatalıysa hiçbir örnek kurulmaz. Başarıda
    /// <paramref name="errors"/> boştur. Fabrika istisnaları <c>snapshot_compile_failed</c> hatasına çevrilir;
    /// doğrulanmış girdide başka istisna beklenmez, beklenmeyen bir istisna çağırana taşınır. Hedef durumları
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
    public static bool TryCompile(
        ConfigSnapshot snapshot,
        PolicyRegistry policies,
        UpstreamStateRegistry upstreamStates,
        ServerTlsIdentity? serverTls,
        [NotNullWhen(true)] out CompiledSnapshot? compiled,
        out IReadOnlyList<ConfigError> errors,
        IReadOnlyDictionary<string, Regex>? reusablePatterns = null)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(policies);
        ArgumentNullException.ThrowIfNull(upstreamStates);
        compiled = null;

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

        var environment = resolved.Environment;
        var forwarding = new ForwardingSettings(ParseNetworks(environment.TrustedProxies), environment.ForwardedHeader,
            environment.TrustedForwardedHosts);
        var outboundRules = new OutboundRules(
            ParseNetworks(environment.Outbound.Allow), ParseNetworks(environment.Outbound.Deny));
        var errorTemplates = ErrorTemplateSet.Create(resolved.ErrorTemplates);

        // Tanım sırası proxy sırası, sonra endpoint sırasıdır: farklı proxy'lerin eşit öncelikli tanımlarında
        // snapshot'ta önce gelen kazanır.
        var definitions = new List<RouteDefinition<CompiledRoute>>();
        var patterns = new Dictionary<string, Regex>(StringComparer.Ordinal);
        var upstreams = new UpstreamRuntime[resolved.Proxies.Count];
        for (var i = 0; i < resolved.Proxies.Count; i++)
        {
            var proxy = resolved.Proxies[i];

            // Proxy başına tek dengeleyici ve şablon seti: endpoint'ler hedef sırasını paylaşır. Kendi politikası
            // olmayan endpoint'ler proxy zincirini paylaşır.
            var upstream = UpstreamRuntime.Create(proxy.Id, proxy.Upstream, upstreamStates, truststores);
            upstreams[i] = upstream;
            var proxyTemplates = ErrorTemplateSet.Create(proxy.ErrorTemplates, errorTemplates);
            var proxyChain = PolicyChain.Create(levels[i].Proxy, []);
            TimeSpan? deadline = proxy.DeadlineSeconds is { } seconds ? TimeSpan.FromSeconds(seconds) : null;
            var errorCondition = ErrorCondition.Create(proxy.ErrorHandling);
            for (var k = 0; k < proxy.Endpoints.Count; k++)
            {
                var endpoint = proxy.Endpoints[k];
                var endpointLevel = levels[i].Endpoints[k];
                var chain = endpointLevel.Count == 0 ? proxyChain : PolicyChain.Create(levels[i].Proxy, endpointLevel);
                var timeout = TimeSpan.FromSeconds(endpoint.TimeoutSeconds ?? proxy.TimeoutSeconds);
                var route = new CompiledRoute(proxy.Id, proxy.BasePath, resolved.Revision, timeout, upstream, chain,
                    proxyTemplates, proxy.Name, deadline, errorCondition);
                var definition = RoutePatterns.Create(proxy.BasePath, endpoint, route, reusablePatterns);
                if (definition.Pattern is { } pattern)
                {
                    // Regex.ToString() kurucuya verilen tam desen metnidir; aynı metnin ilk örneği tutulur.
                    patterns.TryAdd(pattern.ToString(), pattern);
                }

                definitions.Add(definition);
            }
        }

        // Son adım: bağlam kurulduktan sonra derleme başarısız olamaz. Kurulan bağlam ya bu snapshot'la etkinleşir ya da
        // kimlik onu sonraki takasta emekliye ayırır.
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
            serverContext, tlsSettings?.ClientCertificateMode ?? ClientCertificateMode.None);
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
