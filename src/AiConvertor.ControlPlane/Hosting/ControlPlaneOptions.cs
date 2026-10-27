using System.Collections.Frozen;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using AiConvertor.Analytics.Logs;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Net;
using AiConvertor.Core.Outbound;
using Microsoft.Extensions.Configuration;

namespace AiConvertor.ControlPlane.Hosting;

/// <summary>
/// Kontrol düzleminin <c>ControlPlane</c> yapılandırma bölümü (docs/yonetim-api.md "Çalıştırma ve yapılandırma").
/// Yollar yüklemede mutlak yola çevrilir; geçersiz değer <see cref="ControlPlaneConfigurationException"/> verir.
/// </summary>
internal sealed class ControlPlaneOptions
{
    internal const string DataDirectoryKey = "ControlPlane:DataDirectory";
    internal const string ManagementUrlKey = "ControlPlane:ManagementUrl";
    internal const string ManagementCertificateFileKey = "ControlPlane:ManagementCertificate:CertificateFile";
    internal const string ManagementKeyFileKey = "ControlPlane:ManagementCertificate:KeyFile";
    internal const string ManagementHostNamesKey = "ControlPlane:ManagementHostNames";
    internal const string InternalUrlKey = "ControlPlane:InternalUrl";
    internal const string MasterKeyFileKey = "ControlPlane:MasterKeyFile";
    internal const string OutboundAllowKey = "ControlPlane:Outbound:Allow";
    internal const string OutboundDenyKey = "ControlPlane:Outbound:Deny";
    internal const string LogRetentionDaysKey = "ControlPlane:Logs:RetentionDays";
    internal const string LogMaxDatabaseMegabytesKey = "ControlPlane:Logs:MaxDatabaseMegabytes";
    internal const string RevisionRetainCountKey = "ControlPlane:Revisions:RetainCount";
    internal const string AccessUrlTemplateKey = "ControlPlane:AccessUrlTemplate";

    /// <summary><see cref="AccessUrlTemplateKey"/>'de ortam adının yerine geçen yer tutucu (ordinal, büyük/küçük harf duyarlı).</summary>
    internal const string EnvironmentPlaceholder = "{environment}";

    internal const string DefaultDataDirectory = "data";
    internal const string DefaultManagementUrl = "http://127.0.0.1:5000";
    internal const string DefaultInternalUrl = "https://127.0.0.1:5443";
    internal const string DatabaseFileName = "config.db";
    internal const string MasterKeyFileName = "master.key";
    internal const string LogDatabaseFileName = "logs.db";

    /// <summary><see cref="LogMaxDatabaseMegabytesKey"/>'in en küçük değeri (64 MiB; K-036 (d)).</summary>
    internal const int MinLogDatabaseMegabytes = 64;

    /// <summary><see cref="LogMaxDatabaseMegabytesKey"/>'in en büyük değeri (1 TiB).</summary>
    internal const int MaxLogDatabaseMegabytes = 1_048_576;

    /// <summary><see cref="LogMaxDatabaseMegabytesKey"/>'in varsayılanı (10 GiB).</summary>
    internal const int DefaultLogDatabaseMegabytes = 10_240;

    internal const string InvalidLogRetentionDaysMessage =
        "ControlPlane:Logs:RetentionDays must be an integer between 1 and 3650.";

    internal const string InvalidLogMaxDatabaseMegabytesMessage =
        "ControlPlane:Logs:MaxDatabaseMegabytes must be an integer between 64 and 1048576.";

    /// <summary><see cref="RevisionRetainCountKey"/>'in en küçük değeri.</summary>
    internal const int MinRevisionRetainCount = 10;

    /// <summary><see cref="RevisionRetainCountKey"/>'in en büyük değeri.</summary>
    internal const int MaxRevisionRetainCount = 100_000;

    /// <summary><see cref="RevisionRetainCountKey"/>'in varsayılanı.</summary>
    internal const int DefaultRevisionRetainCount = 100;

    internal const string InvalidRevisionRetainCountMessage =
        "ControlPlane:Revisions:RetainCount must be an integer from 10 to 100000.";

    internal const string InvalidAccessUrlTemplateMessage = "ControlPlane:AccessUrlTemplate must be an absolute http or "
        + "https URL without user info, query or fragment.";

    internal const string AccessUrlSelfTargetMessage =
        "ControlPlane:AccessUrlTemplate must not point to a control plane listener.";

    private const long BytesPerMegabyte = 1_048_576;

    // Şablon başlatmada bu adla denenir: geçerli bir ortam adıdır, yer tutucunun konumunu (host, yol, port) sınar.
    private const string SampleEnvironment = "environment";

    // ManagementUrl kuralları 1–6 (T-M5b-11). Mesajlar anahtar öneklidir ve yapılandırılan değeri içermez.
    internal const string WildcardHostMessage =
        "ControlPlane:ManagementUrl: wildcard host names are not supported; use 0.0.0.0 or [::] with https.";

    internal const string InvalidUrlMessage =
        "ControlPlane:ManagementUrl must be an absolute http or https URL with no path, query or fragment.";

    internal const string NonLoopbackHttpMessage =
        "ControlPlane:ManagementUrl: a non-loopback management listener requires https.";

    internal const string HttpsHostMessage =
        "ControlPlane:ManagementUrl: the https host must be an IP address or localhost.";

    internal const string CertificateRequiredMessage = "ControlPlane:ManagementCertificate:CertificateFile and KeyFile "
        + "are required for an https management listener.";

    internal const string CertificateWithoutHttpsMessage =
        "ControlPlane:ManagementCertificate is only used with an https management listener.";

    internal const string InvalidHostNamesMessage = "ControlPlane:ManagementHostNames must contain DNS names of 1–253 "
        + "ASCII characters with labels of 1–63 letters, digits or hyphens.";

    internal const string InvalidInternalUrlMessage =
        "ControlPlane:InternalUrl must be an absolute https URL with an IP address host and no path, query or fragment.";

    internal const string InternalPortConflictMessage = "ControlPlane:InternalUrl must not use the management port.";

    private const string LocalhostName = "localhost";
    private const int MaxHostNameLength = 253;
    private const int MaxLabelLength = 63;

    /// <summary>Veri dizininin mutlak yolu.</summary>
    public required string DataDirectory { get; init; }

    /// <summary>Master key dosyasının mutlak yolu: açıkça verilen ya da <c>&lt;DataDirectory&gt;/master.key</c>.</summary>
    public required string MasterKeyPath { get; init; }

    /// <summary><c>ControlPlane:MasterKeyFile</c> açıkça verildiyse true; o durumda anahtar hiçbir zaman üretilmez.</summary>
    public required bool MasterKeyConfigured { get; init; }

    /// <summary>Yönetim dinleyicisi.</summary>
    public required ManagementListenerAddress Management { get; init; }

    /// <summary>
    /// HTTPS yönetim dinleyicisinin PEM dosyaları (<c>ControlPlane:ManagementCertificate</c>). Yalnız
    /// <see cref="ManagementListenerAddress.Https"/> iken vardır; dosyalar başlatmada okunur
    /// (<see cref="ManagementCertificate.Load"/>).
    /// </summary>
    public required ManagementCertificateFiles? ManagementCertificateFiles { get; init; }

    /// <summary>
    /// Yönetim dinleyicisinin loopback adlarına ve bağlantının yerel adresine ek olarak kabul ettiği <c>Host</c> adları
    /// (<c>ControlPlane:ManagementHostNames</c>; ordinal, büyük/küçük harfe duyarsız). Varsayılanı boştur.
    /// </summary>
    public required FrozenSet<string> ManagementHostNames { get; init; }

    /// <summary>İç (Worker ↔ CP) dinleyicinin adresi (<c>ControlPlane:InternalUrl</c>; K-023).</summary>
    public required InternalListenerAddress Internal { get; init; }

    /// <summary>
    /// Kontrol düzleminin kendi giden bağlantı kuralları (<c>ControlPlane:Outbound</c>): API tanımı URL'den çekilirken ve
    /// test isteği ortamın erişim adresine gönderilirken Outbound Guard bunları uygular; ortamların <c>outbound</c>
    /// listeleri uygulanmaz (K-022, K-037 (h)). Varsayılan listeler boştur.
    /// </summary>
    public required OutboundRules Outbound { get; init; }

    /// <summary>
    /// Log deposunun seçenekleri (<c>ControlPlane:Logs</c>; K-036 (d)): <c>&lt;DataDirectory&gt;/logs.db</c>, saklama süresi
    /// ve boyut tavanı. Dosya başlangıçta oluşturulmaz; ilk alımda ya da aramada açılır (MR-8).
    /// </summary>
    public required TrafficLogStoreOptions Logs { get; init; }

    /// <summary>
    /// Dağıtımın budamada koruduğu en yeni revizyon sayısı (<c>ControlPlane:Revisions:RetainCount</c>; FR-12.3):
    /// <see cref="MinRevisionRetainCount"/>–<see cref="MaxRevisionRetainCount"/>, varsayılan
    /// <see cref="DefaultRevisionRetainCount"/>. <c>keep</c> işaretli revizyonlar bu sayıdan bağımsız olarak korunur.
    /// </summary>
    public required int RevisionRetainCount { get; init; }

    /// <summary>
    /// Ortam erişim adresinin doğrulanmış şablonu (<c>ControlPlane:AccessUrlTemplate</c>; FR-12.1); yoksa null ve erişim
    /// adresi yazılmaz. Adres yalnız <see cref="AccessUrl"/> ile üretilir.
    /// </summary>
    public required string? AccessUrlTemplate { get; init; }

    /// <summary>Yapılandırma veritabanının mutlak yolu.</summary>
    public string DatabasePath => Path.Combine(DataDirectory, DatabaseFileName);

    /// <summary>
    /// Bölümü okur; göreli yollar <paramref name="contentRootPath"/>'e göre çözülür. Erişim adresi şablonu en son kontrol
    /// düzleminin dinleyicileriyle karşılaştırılır (<see cref="RejectSelfTarget"/>).
    /// </summary>
    /// <param name="configuration">Yapılandırma.</param>
    /// <param name="contentRootPath">Göreli yolların kökü.</param>
    /// <param name="localAddresses">
    /// Makinenin yerel adresleri; null ise ağ arayüzlerinden okunur (<see cref="MachineAddresses"/>). Yalnız testler verir.
    /// </param>
    internal static ControlPlaneOptions Load(IConfiguration configuration, string contentRootPath,
        Func<IReadOnlyList<IPAddress>>? localAddresses = null)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentException.ThrowIfNullOrEmpty(contentRootPath);

        var dataDirectory = ResolvePath(
            configuration[DataDirectoryKey] ?? DefaultDataDirectory, DataDirectoryKey, contentRootPath);
        var masterKeyFile = configuration[MasterKeyFileKey];
        var management = ParseManagementUrl(configuration[ManagementUrlKey] ?? DefaultManagementUrl);
        var options = new ControlPlaneOptions
        {
            DataDirectory = dataDirectory,
            MasterKeyPath = masterKeyFile is null
                ? Path.Combine(dataDirectory, MasterKeyFileName)
                : ResolvePath(masterKeyFile, MasterKeyFileKey, contentRootPath),
            MasterKeyConfigured = masterKeyFile is not null,
            Management = management,
            ManagementCertificateFiles = ParseManagementCertificate(configuration, management.Https, contentRootPath),
            ManagementHostNames = ParseHostNames(configuration),
            Internal = ParseInternalUrl(configuration[InternalUrlKey] ?? DefaultInternalUrl, management.Port),
            Outbound = new OutboundRules(
                ParseCidrList(configuration, OutboundAllowKey), ParseCidrList(configuration, OutboundDenyKey)),
            Logs = new TrafficLogStoreOptions
            {
                DatabasePath = Path.Combine(dataDirectory, LogDatabaseFileName),
                RetentionDays = ParseInteger(configuration[LogRetentionDaysKey], TrafficLogStoreOptions.MinRetentionDays,
                    TrafficLogStoreOptions.MaxRetentionDays, TrafficLogStoreOptions.DefaultRetentionDays,
                    InvalidLogRetentionDaysMessage),
                MaxDatabaseBytes = BytesPerMegabyte * ParseInteger(configuration[LogMaxDatabaseMegabytesKey],
                    MinLogDatabaseMegabytes, MaxLogDatabaseMegabytes, DefaultLogDatabaseMegabytes,
                    InvalidLogMaxDatabaseMegabytesMessage),
            },
            RevisionRetainCount = ParseInteger(configuration[RevisionRetainCountKey], MinRevisionRetainCount,
                MaxRevisionRetainCount, DefaultRevisionRetainCount, InvalidRevisionRetainCountMessage),
            AccessUrlTemplate = ParseAccessUrlTemplate(configuration[AccessUrlTemplateKey]),
        };
        RejectSelfTarget(options.AccessUrlTemplate, options.Management, options.Internal,
            localAddresses ?? MachineAddresses);
        return options;
    }

    /// <summary>
    /// t2-8: test isteği kontrol düzleminin kendi dinleyicisine gitmesin (docs/yonetim-api.md "Test isteği"). Şablonun
    /// host'u IP literali ise ve portu (yazılmamışsa <c>http</c> 80, <c>https</c> 443) yönetim ya da iç dinleyicinin
    /// portuna eşitse şu durumlarda <see cref="AccessUrlSelfTargetMessage"/> fırlar: IP dinleyicinin IP'sidir; ya da
    /// dinleyici belirtilmemiş adrestedir (<c>0.0.0.0</c>, <c>[::]</c>) ve IP makinenin yerel adreslerinden biridir ya da
    /// loopback'tir. <c>localhost</c> yönetim dinleyicisinde her loopback IP eşleşir. IPv4'e eşlenmiş IPv6 IPv4 sayılır.
    /// Ad host'u (yer tutuculu host dahil) denetlenmez; DNS adıyla dinleyiciye çözülen şablon kalan risktir.
    /// </summary>
    /// <param name="template">Doğrulanmış şablon ya da null (şablon yok).</param>
    /// <param name="management">Yönetim dinleyicisi.</param>
    /// <param name="internalListener">İç dinleyici.</param>
    /// <param name="localAddresses">Makinenin yerel adresleri; yalnız belirtilmemiş adresteki dinleyicinin portu
    /// eşleşirse çağrılır.</param>
    /// <exception cref="ControlPlaneConfigurationException">Şablon bir dinleyiciyi gösteriyor.</exception>
    internal static void RejectSelfTarget(string? template, ManagementListenerAddress management,
        InternalListenerAddress internalListener, Func<IReadOnlyList<IPAddress>> localAddresses)
    {
        ArgumentNullException.ThrowIfNull(management);
        ArgumentNullException.ThrowIfNull(internalListener);
        ArgumentNullException.ThrowIfNull(localAddresses);
        if (template is null
            || !Uri.TryCreate(template.Replace(EnvironmentPlaceholder, SampleEnvironment, StringComparison.Ordinal),
                UriKind.Absolute, out var uri)
            || uri.HostNameType is not (UriHostNameType.IPv4 or UriHostNameType.IPv6)
            || !IPAddress.TryParse(uri.Host.AsSpan().Trim("[]"), out var parsed))
        {
            return;
        }

        var target = Canonical(parsed);
        if ((uri.Port == management.Port && PointsTo(target, management.Address, localAddresses))
            || (uri.Port == internalListener.Port && PointsTo(target, internalListener.Address, localAddresses)))
        {
            throw new ControlPlaneConfigurationException(AccessUrlSelfTargetMessage);
        }
    }

    /// <summary>Makinenin ağ arayüzlerindeki tek noktaya yayın adresleri (loopback dahil).</summary>
    internal static IReadOnlyList<IPAddress> MachineAddresses() =>
        [.. NetworkInterface.GetAllNetworkInterfaces()
            .SelectMany(nic => nic.GetIPProperties().UnicastAddresses)
            .Select(unicast => unicast.Address)];

    /// <summary>
    /// Ortamın erişim adresi (FR-12.1; docs/yonetim-api.md "Ortamlar"): şablondaki her <see cref="EnvironmentPlaceholder"/>
    /// ortam adıyla değiştirilir; sonuç mutlak <c>http</c>/<c>https</c> URI'nin normalleştirilmiş biçimidir ve sonundaki
    /// <c>/</c>'ler atılır. Şablon yoksa, ad kimlik kuralına uymuyorsa ya da adla geçerli bir URI çıkmıyorsa null'dır
    /// (fail-closed). Adresi üreten tek yer burasıdır.
    /// </summary>
    internal string? AccessUrl(string environment)
    {
        ArgumentNullException.ThrowIfNull(environment);
        return AccessUrlTemplate is { } template && ConfigNames.IsIdentifier(environment)
            ? Substitute(template, environment)
            : null;
    }

    /// <summary>
    /// <c>ControlPlane:AccessUrlTemplate</c>: yoksa null. Değer mutlak bir <c>http</c> ya da <c>https</c> URL'si olmalıdır;
    /// kullanıcı bilgisi, sorgu ve parça olamaz (ham metinde <c>@</c>, <c>?</c> ya da <c>#</c> da reddedilir) ve yer
    /// tutucu örnek bir adla değiştirilince geçerli mutlak URI çıkmalıdır; böylece yer tutucu yalnız host'ta ya da yolda
    /// olabilir. Aksi halde (boş değer dahil) <see cref="InvalidAccessUrlTemplateMessage"/>; mesaj değeri içermez.
    /// </summary>
    internal static string? ParseAccessUrlTemplate(string? value)
    {
        if (value is null)
        {
            return null;
        }

        // Ham metin denetimi Uri'den önce gelir: Uri boş sorguyu ve parçayı ayrı bir değer olarak göstermeyebilir.
        if (!UrlAuthority.TrySplit(value, out var authority, out _)
            || authority.Contains('@', StringComparison.Ordinal)
            || value.AsSpan().IndexOfAny('?', '#') >= 0
            || Substitute(value, SampleEnvironment) is null)
        {
            throw new ControlPlaneConfigurationException(InvalidAccessUrlTemplateMessage);
        }

        return value;
    }

    /// <summary>
    /// Ondalık tam sayı anahtarı: yoksa <paramref name="defaultValue"/>; isteğe bağlı işaretli ASCII rakamlar dışında bir
    /// değer (boş değer, boşluk ve ondalık dahil) ya da aralık dışı sayı <paramref name="message"/> ile reddedilir. Mesaj
    /// değeri içermez.
    /// </summary>
    internal static int ParseInteger(string? value, int min, int max, int defaultValue, string message)
    {
        if (value is null)
        {
            return defaultValue;
        }

        return int.TryParse(value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var parsed)
            && parsed >= min && parsed <= max
                ? parsed
                : throw new ControlPlaneConfigurationException(message);
    }

    /// <summary>
    /// CIDR listesini okur: anahtarın kendi değeri virgülle ayrılmış liste (ör. ortam değişkeninden
    /// <c>10.0.0.0/8,192.168.0.0/16</c>), alt anahtarları ise dizi biçimidir (ör. JSON'daki <c>["10.0.0.0/8"]</c>); ikisi
    /// birleşir. Tamamen boş değer boş listedir. Ayrıştırılamayan ya da boş öğe
    /// <see cref="ControlPlaneConfigurationException"/> verir; mesaj değeri içermez.
    /// </summary>
    internal static IReadOnlyList<IPNetwork> ParseCidrList(IConfiguration configuration, string key)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var networks = new List<IPNetwork>();
        foreach (var item in ListItems(configuration, key))
        {
            networks.Add(item is not null && CidrParser.TryParse(item, out var network)
                ? network
                : throw new ControlPlaneConfigurationException(
                    $"{key} must be a list of CIDR ranges (e.g. 10.0.0.0/8 or fd00::/8)."));
        }

        return networks;
    }

    /// <summary>
    /// <c>ControlPlane:ManagementHostNames</c>'i <see cref="ParseCidrList"/> düzeniyle okur. Her öğe RFC 1123 ASCII adıdır:
    /// etiketler 1–63 harf, rakam ya da tire, toplam en çok 253 karakter; joker ve sondaki nokta yoktur. Geçersiz ya da boş
    /// öğe <see cref="InvalidHostNamesMessage"/> verir.
    /// </summary>
    internal static FrozenSet<string> ParseHostNames(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var names = new List<string>();
        foreach (var item in ListItems(configuration, ManagementHostNamesKey))
        {
            names.Add(item is not null && IsDnsName(item)
                ? item
                : throw new ControlPlaneConfigurationException(InvalidHostNamesMessage));
        }

        return names.ToFrozenSet(StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>
    /// <c>ControlPlane:ManagementUrl</c>'nin 1–5. kurallarını sırayla uygular (görev T-M5b-11 "ManagementUrl kuralları"):
    /// joker host, URL yapısı, düz HTTP'de loopback host, HTTPS'te IP literali ya da <c>localhost</c>, <c>localhost</c>
    /// portu. Sertifika kuralı (6) <see cref="Load"/>'dadır.
    /// </summary>
    internal static ManagementListenerAddress ParseManagementUrl(string value)
    {
        ArgumentNullException.ThrowIfNull(value);

        // Kural 1: joker hostlar ("*", "+") Uri ile ayrıştırılamaz; bu yüzden ham metnin host kısmına bakılır.
        var authority = UrlAuthority.TrySplit(value, out var split, out var remainder) ? split : null;
        if (authority is not null && HostOf(authority) is "*" or "+")
        {
            throw new ControlPlaneConfigurationException(WildcardHostMessage);
        }

        // Kural 2: yol, sorgu, fragment ve userinfo ham metinde denetlenir; Uri nokta segmentlerini ve boş sorguyu
        // normalleştirir.
        if (authority is null
            || authority.Contains('@', StringComparison.Ordinal)
            || remainder is not ("" or "/")
            || !Uri.TryCreate(value, UriKind.Absolute, out var uri)
            || uri.Scheme is not ("http" or "https"))
        {
            throw new ControlPlaneConfigurationException(InvalidUrlMessage);
        }

        var https = string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal);
        var localhost = uri.HostNameType == UriHostNameType.Dns
            && string.Equals(uri.Host, LocalhostName, StringComparison.OrdinalIgnoreCase);
        IPAddress? address = null;
        if (uri.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6
            && !IPAddress.TryParse(uri.Host.AsSpan().Trim("[]"), out address))
        {
            throw new ControlPlaneConfigurationException(InvalidUrlMessage);
        }

        // Kural 3: yönetici parolası ve Bearer token'lar düz HTTP'de makine dışına çıkmaz (MR-15, K-025). IPv4'e eşlenmiş
        // ::ffff:127.0.0.1 loopback sayılmaz; izinli tek IPv6 adresi ::1'dir.
        if (!https && !localhost && (address is null || !IsLoopbackAddress(address)))
        {
            throw new ControlPlaneConfigurationException(NonLoopbackHttpMessage);
        }

        // Kural 4: ad çözümü dinlenen adresi belirsiz kılar. DNS adı Host kümesine ManagementHostNames ile girer.
        if (https && !localhost && address is null)
        {
            throw new ControlPlaneConfigurationException(HttpsHostMessage);
        }

        // Kural 5: Kestrel localhost'ta dinamik portu desteklemez.
        if (localhost && uri.Port is < 1 or > IPEndPoint.MaxPort)
        {
            throw new ControlPlaneConfigurationException(InvalidUrlMessage);
        }

        return new ManagementListenerAddress(address, uri.Port, https);
    }

    /// <summary>
    /// <c>ControlPlane:InternalUrl</c> kurallarını sırayla uygular (görev T-M5-05): mutlak https URL, IP literali host,
    /// boş yol; sonra yönetim portundan farklı port (<paramref name="managementPort"/>). Mesajlar değeri içermez.
    /// </summary>
    internal static InternalListenerAddress ParseInternalUrl(string value, int managementPort)
    {
        ArgumentNullException.ThrowIfNull(value);

        // Hat yerel porta göre ayrıldığı için her arayüz izinlidir (0.0.0.0, [::]); kimliği mTLS kanıtlar. Joker adlar
        // ("*", "+"), localhost ve DNS adları reddedilir: Kestrel localhost'ta dinamik portu desteklemez, ad çözümü
        // dinlenen adresi belirsiz kılar.
        if (!UrlAuthority.TrySplit(value, out var authority, out var remainder)
            || authority.Contains('@', StringComparison.Ordinal)
            || remainder is not ("" or "/")
            || !Uri.TryCreate(value, UriKind.Absolute, out var uri)
            || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal)
            || uri.HostNameType is not (UriHostNameType.IPv4 or UriHostNameType.IPv6)
            || !IPAddress.TryParse(uri.Host.AsSpan().Trim("[]"), out var address))
        {
            throw new ControlPlaneConfigurationException(InvalidInternalUrlMessage);
        }

        // Port 0 her iki dinleyicide ayrı bir dinamik port verir; çakışma yalnız açık portta olur.
        if (uri.Port != 0 && uri.Port == managementPort)
        {
            throw new ControlPlaneConfigurationException(InternalPortConflictMessage);
        }

        return new InternalListenerAddress(address, uri.Port);
    }

    // Kural 6: HTTPS'te iki dosya da gerekir. Düz HTTP'de verilen sertifika sessizce yok sayılmaz: işletmeci TLS
    // beklerken parola düz metin taşınırdı.
    private static ManagementCertificateFiles? ParseManagementCertificate(IConfiguration configuration, bool https,
        string contentRootPath)
    {
        var certificateFile = configuration[ManagementCertificateFileKey];
        var keyFile = configuration[ManagementKeyFileKey];
        if (!https)
        {
            return string.IsNullOrWhiteSpace(certificateFile) && string.IsNullOrWhiteSpace(keyFile)
                ? null
                : throw new ControlPlaneConfigurationException(CertificateWithoutHttpsMessage);
        }

        if (string.IsNullOrWhiteSpace(certificateFile) || string.IsNullOrWhiteSpace(keyFile))
        {
            throw new ControlPlaneConfigurationException(CertificateRequiredMessage);
        }

        return new ManagementCertificateFiles(
            ResolvePath(certificateFile, ManagementCertificateFileKey, contentRootPath),
            ResolvePath(keyFile, ManagementKeyFileKey, contentRootPath));
    }

    // Anahtarın kendi değeri virgülle ayrılmış liste, alt anahtarları dizi biçimidir; öğeler kırpılır. Tamamen boş değer
    // öğe vermez; boş öğe "" (değersiz alt anahtar null) olarak döner ve çağıran reddeder.
    private static IEnumerable<string?> ListItems(IConfiguration configuration, string key)
    {
        var section = configuration.GetSection(key);
        if (!string.IsNullOrWhiteSpace(section.Value))
        {
            foreach (var item in section.Value.Split(','))
            {
                yield return item.Trim();
            }
        }

        foreach (var child in section.GetChildren())
        {
            yield return child.Value?.Trim();
        }
    }

    private static bool IsDnsName(string name)
    {
        if (name.Length is 0 or > MaxHostNameLength)
        {
            return false;
        }

        foreach (var range in name.AsSpan().Split('.'))
        {
            var label = name.AsSpan()[range];
            if (label.Length is 0 or > MaxLabelLength)
            {
                return false;
            }

            foreach (var c in label)
            {
                if (!char.IsAsciiLetterOrDigit(c) && c != '-')
                {
                    return false;
                }
            }
        }

        return true;
    }

    // Yer tutucuları değiştirir ve sonucu mutlak http/https URI olarak doğrular; kullanıcı bilgisi, sorgu ya da parça
    // çıkarsa null. Normalleştirilmiş biçim (AbsoluteUri) her zaman geçerli bir URL metnidir.
    private static string? Substitute(string template, string environment)
    {
        var text = template.Replace(EnvironmentPlaceholder, environment, StringComparison.Ordinal);
        return Uri.TryCreate(text, UriKind.Absolute, out var uri)
            && uri.Scheme is ("http" or "https")
            && uri.UserInfo.Length == 0
            && uri.Query.Length == 0
            && uri.Fragment.Length == 0
                ? uri.AbsoluteUri.TrimEnd('/')
                : null;
    }

    private static bool IsLoopbackAddress(IPAddress address) => address.AddressFamily == AddressFamily.InterNetwork
        ? address.GetAddressBytes()[0] == 127
        : address.Equals(IPAddress.IPv6Loopback);

    // Dinleyicinin adresi null ise yönetim dinleyicisi localhost'tadır (Kestrel 127.0.0.1 ve ::1'e bağlanır).
    private static bool PointsTo(IPAddress target, IPAddress? listener, Func<IReadOnlyList<IPAddress>> localAddresses)
    {
        if (listener is null)
        {
            return IPAddress.IsLoopback(target);
        }

        var bound = Canonical(listener);
        if (!bound.Equals(IPAddress.Any) && !bound.Equals(IPAddress.IPv6Any))
        {
            return SameAddress(target, bound);
        }

        return IPAddress.IsLoopback(target) || localAddresses().Any(local => SameAddress(target, Canonical(local)));
    }

    private static IPAddress Canonical(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    // IPv6 kapsam kimliği (%zone) karşılaştırılmaz: aynı adresin arayüz eki dinleyiciyi değiştirmez.
    private static bool SameAddress(IPAddress left, IPAddress right) => left.AddressFamily == right.AddressFamily
        && left.GetAddressBytes().AsSpan().SequenceEqual(right.GetAddressBytes());

    private static string ResolvePath(string value, string key, string contentRootPath)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new ControlPlaneConfigurationException($"{key} must not be empty.");
        }

        try
        {
            return Path.GetFullPath(value, contentRootPath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new ControlPlaneConfigurationException($"{key} is not a valid path.", ex);
        }
    }

    private static string HostOf(string authority)
    {
        var host = authority[(authority.LastIndexOf('@') + 1)..];
        if (host.StartsWith('['))
        {
            var close = host.IndexOf(']', StringComparison.Ordinal);
            return close < 0 ? host : host[..(close + 1)];
        }

        var colon = host.IndexOf(':', StringComparison.Ordinal);
        return colon < 0 ? host : host[..colon];
    }
}

/// <summary>
/// Yönetim dinleyicisinin adresi. <see cref="Address"/> null ise <c>localhost</c>'tur; <see cref="Https"/> true ise
/// dinleyici <c>ControlPlane:ManagementCertificate</c>'la TLS'tir.
/// </summary>
internal sealed record ManagementListenerAddress(IPAddress? Address, int Port, bool Https);

/// <summary>HTTPS yönetim dinleyicisinin sertifika (zincir) ve özel anahtar PEM dosyalarının mutlak yolları.</summary>
internal sealed record ManagementCertificateFiles(string CertificateFile, string KeyFile);

/// <summary>İç dinleyicinin adresi: bir IP literali (<c>0.0.0.0</c> ve <c>::</c> dahil) ve port (0 = dinamik).</summary>
internal sealed record InternalListenerAddress(IPAddress Address, int Port);
