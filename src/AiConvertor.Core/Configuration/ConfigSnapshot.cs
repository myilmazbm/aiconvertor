using System.Collections.ObjectModel;
using System.Text.Json.Serialization;

namespace AiConvertor.Core.Configuration;

// JSON adları SnakeCaseLower adlandırma politikasıyla özellik adlarından türetilir (SnapshotJsonContext).
// Biçim sözleşmesi: docs/snapshot-bicimi.md. Anlamsal kurallar (aralıklar, yollar, URL'ler) burada değil,
// doğrulayıcıdadır; bu tipler yalnız şemanın şeklini taşır.
//
// Varsayılanlar ve kaynak üreteci: System.Text.Json kaynak üreteci init-only özellikleri nesne başlatıcısında atar
// ve JSON'da bulunmayan alan için default(T) geçirir; özellik başlatıcısındaki varsayılan böylece ezilir. Bu yüzden:
// - Referans tipli varsayılanlarda init erişimcisi null'ı varsayılana çevirir. JSON'daki açık null buraya ulaşmaz;
//   RespectNullableAnnotations onu okuma sırasında reddeder.
// - Sıfır olmayan sayı varsayılanlarında JSON, alanı yalnız bulunduğunda yazan internal bir özelliğe bağlanır.
// - Enum varsayılanları, değeri 0 olan üyedir (ConfigEnums).
// - Sözlükler init'te anahtarların ordinal sırasıyla salt okunur bir kopyaya çevrilir: kanonik çıktı girdideki anahtar
//   sırasından bağımsızdır ve aynı içerik farklı sırayla kurulsa da özet değişmez (M4).

/// <summary>Gateway'in okuduğu yapılandırma snapshot'ı (şema v1).</summary>
public sealed record ConfigSnapshot
{
    private readonly IReadOnlyDictionary<string, string> _variables = ReadOnlyDictionary<string, string>.Empty;
    private readonly IReadOnlyList<PolicyDefinition> _policies = [];
    private readonly IReadOnlyDictionary<string, ErrorTemplate> _errorTemplates =
        ReadOnlyDictionary<string, ErrorTemplate>.Empty;

    public required int SchemaVersion { get; init; }

    public required long Revision { get; init; }

    public required EnvironmentDefinition Environment { get; init; }

    public IReadOnlyDictionary<string, string> Variables
    {
        get => _variables;
        init => _variables = OrdinalDictionary.Copy(value);
    }

    /// <summary>Global politika tanımları; yalnız <c>global_policies</c> ile anıldıkları yerde uygulanır.</summary>
    public IReadOnlyList<PolicyDefinition> Policies
    {
        get => _policies;
        init => _policies = value ?? [];
    }

    public IReadOnlyDictionary<string, ErrorTemplate> ErrorTemplates
    {
        get => _errorTemplates;
        init => _errorTemplates = OrdinalDictionary.Copy(value);
    }

    public required IReadOnlyList<ApiProxy> Proxies { get; init; }
}

/// <summary>Snapshot'ın ait olduğu ortam (MR-4).</summary>
public sealed record EnvironmentDefinition
{
    private readonly IReadOnlyList<string> _trustedProxies = [];
    private readonly IReadOnlyList<string> _trustedForwardedHosts = [];
    private readonly OutboundSettings _outbound = new();

    public required string Name { get; init; }

    public required EnvironmentType Type { get; init; }

    public required ProtocolFamily ProtocolFamily { get; init; }

    public IReadOnlyList<string> TrustedProxies
    {
        get => _trustedProxies;
        init => _trustedProxies = value ?? [];
    }

    public ForwardedHeaderMode ForwardedHeader { get; init; }

    public IReadOnlyList<string> TrustedForwardedHosts
    {
        get => _trustedForwardedHosts;
        init => _trustedForwardedHosts = value ?? [];
    }

    public OutboundSettings Outbound
    {
        get => _outbound;
        init => _outbound = value ?? new();
    }

    /// <summary>
    /// Ortamın TLS malzemesi (K-031); null ise yoktur ve yazılmaz. Böylece bu alanı kullanmayan snapshot'ın kanonik
    /// baytları ve özeti değişmez.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public TlsSettings? Tls { get; init; }
}

/// <summary>Outbound Guard'ın izin ve engel listeleri (CIDR).</summary>
public sealed record OutboundSettings
{
    private readonly IReadOnlyList<string> _allow = [];
    private readonly IReadOnlyList<string> _deny = [];

    public IReadOnlyList<string> Allow
    {
        get => _allow;
        init => _allow = value ?? [];
    }

    public IReadOnlyList<string> Deny
    {
        get => _deny;
        init => _deny = value ?? [];
    }
}

/// <summary>Bir API proxy'si: taban yolu, endpoint'leri ve upstream'i.</summary>
public sealed record ApiProxy
{
    private int _timeoutSeconds = 30;
    private readonly IReadOnlyList<PolicyDefinition> _policies = [];
    private readonly IReadOnlyList<string> _globalPolicies = [];
    private readonly IReadOnlyList<string>? _disabledPolicies;
    private readonly IReadOnlyDictionary<string, ErrorTemplate> _errorTemplates =
        ReadOnlyDictionary<string, ErrorTemplate>.Empty;

    public required string Id { get; init; }

    public required string Name { get; init; }

    /// <summary>
    /// Proxy'nin meta verisi (FR-1.4); null ise yoktur ve yazılmaz. Böylece bu alanı kullanmayan snapshot'ın kanonik
    /// baytları ve özeti değişmez. Kanonik sırada <c>name</c>'den hemen sonra gelir (bildirim sırası). Trafik davranışı
    /// yoktur; Gateway alanı okur, kullanmaz.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ProxyMetadata? Metadata { get; init; }

    public required ProxyType Type { get; init; }

    public required string BasePath { get; init; }

    /// <summary>
    /// Client Route: ek taban yolları, host ve başlık ölçütleri (FR-1.3, K-040); null ise yoktur ve yazılmaz. Boş nesne
    /// ölçütsüz proxy ile aynıdır.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ClientRouteSettings? ClientRoute { get; init; }

    /// <summary>
    /// İstemcinin yazdığı yol baytlarının iletilmesi (K-042 (k)); <c>false</c> iken yazılmaz. Böylece bu alanı kullanmayan
    /// snapshot'ın kanonik baytları ve özeti değişmez.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool RawPath { get; init; }

    [JsonIgnore]
    public int TimeoutSeconds
    {
        get => _timeoutSeconds;
        init => _timeoutSeconds = value;
    }

    // Yalnız JSON içindir; bkz. dosya başındaki "Varsayılanlar ve kaynak üreteci".
    [JsonInclude]
    [JsonPropertyName("timeout_seconds")]
    internal int TimeoutSecondsJson
    {
        get => _timeoutSeconds;
        set => _timeoutSeconds = value;
    }

    /// <summary>
    /// Retry ve failover dahil toplam istek süresi (FR-2.6); null ise
    /// max(<see cref="UpstreamDefaults.DeadlineSeconds"/>, rotanın etkin <c>timeout_seconds</c> değeri).
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? DeadlineSeconds { get; init; }

    public required IReadOnlyList<ApiEndpoint> Endpoints { get; init; }

    public required Upstream Upstream { get; init; }

    public IReadOnlyList<PolicyDefinition> Policies
    {
        get => _policies;
        init => _policies = value ?? [];
    }

    public IReadOnlyList<string> GlobalPolicies
    {
        get => _globalPolicies;
        init => _globalPolicies = value ?? [];
    }

    /// <summary>
    /// Bu proxy'de kapalı olan politikaların kimlikleri (FR-4.5, K-043 (k)); null ise kapalı politika yoktur ve alan
    /// yazılmaz. Boş liste null olur: aynı anlamın iki kanonik yazımı ve iki özeti olmaz.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<string>? DisabledPolicies
    {
        get => _disabledPolicies;
        init => _disabledPolicies = value is { Count: 0 } ? null : value;
    }

    public IReadOnlyDictionary<string, ErrorTemplate> ErrorTemplates
    {
        get => _errorTemplates;
        init => _errorTemplates = OrdinalDictionary.Copy(value);
    }

    /// <summary>
    /// Upstream yanıtının hata sayılma koşulu (FR-2.9); null ise koşul yoktur ve backend yanıtlarında yanıt aşaması
    /// çalışır (1.0 davranışı).
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ErrorHandlingSettings? ErrorHandling { get; init; }

    /// <summary>
    /// Proxy'nin bu ortamdaki anahtarı (FR-1.4, K-034); null ise yoktur ve yazılmaz. Kontrol düzlemi dağıtımda doldurur;
    /// taslak gövdesinde bulunamaz. <see cref="ProxyKeySettings.ToString"/> özeti yazmaz.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ProxyKeySettings? ProxyKey { get; init; }
}

/// <summary>
/// Proxy'nin meta verisi (FR-1.4; docs/snapshot-bicimi.md "<c>proxies[].metadata</c>"): açıklama, kategoriler, kullanım
/// ve paylaşım tipi. Nesne varken <c>categories</c>, <c>usage</c> ve <c>sharing</c> varsayılanlarıyla da yazılır;
/// <c>description</c> yalnız değeri varsa yazılır. Değişken çözülmez; <c>${</c> düz metindir.
/// </summary>
public sealed record ProxyMetadata
{
    private readonly IReadOnlyList<string> _categories = [];

    /// <summary>Açıklama; null ise yoktur.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Description { get; init; }

    /// <summary>Kategoriler (portalda bulunabilirlik); varsayılan boş liste.</summary>
    public IReadOnlyList<string> Categories
    {
        get => _categories;
        init => _categories = value ?? [];
    }

    public ProxyUsage Usage { get; init; }

    public ProxySharing Sharing { get; init; }
}

/// <summary>
/// Proxy'nin Client Route ölçütleri (FR-1.3, K-040 (c), (d)). Nesne varken üç liste boş da olsa yazılır. Boş liste ölçüt
/// değildir. Ölçütler güvenlik sınırı değildir: istemci host'u ve başlığı kendisi yazar.
/// </summary>
public sealed record ClientRouteSettings
{
    private readonly IReadOnlyList<string> _paths = [];
    private readonly IReadOnlyList<string> _hosts = [];
    private readonly IReadOnlyList<RouteHeaderMatch> _headers = [];

    /// <summary><c>base_path</c>'e eklenen taban yolları.</summary>
    public IReadOnlyList<string> Paths
    {
        get => _paths;
        init => _paths = value ?? [];
    }

    /// <summary>Kabul edilen host'lar; öğeler VEYA ile birleşir.</summary>
    public IReadOnlyList<string> Hosts
    {
        get => _hosts;
        init => _hosts = value ?? [];
    }

    /// <summary>İstenen başlıklar; öğeler VE ile birleşir.</summary>
    public IReadOnlyList<RouteHeaderMatch> Headers
    {
        get => _headers;
        init => _headers = value ?? [];
    }
}

/// <summary>Client Route'un başlık ölçütü: başlık istekte bir kez bulunur ve değeri ordinal eşittir.</summary>
public sealed record RouteHeaderMatch
{
    public required string Name { get; init; }

    /// <summary>Beklenen değer; secret değildir ve dışa aktarımda açık yazılır.</summary>
    public required string Value { get; init; }
}

/// <summary>Proxy altındaki bir endpoint.</summary>
public sealed record ApiEndpoint
{
    private readonly IReadOnlyList<string> _methods = [];
    private readonly IReadOnlyList<PolicyDefinition> _policies = [];
    private readonly IReadOnlyList<string> _globalPolicies = [];

    public required string Path { get; init; }

    public PathMatchType Match { get; init; } = PathMatchType.Path;

    // Boş liste tüm metotlar demektir.
    public IReadOnlyList<string> Methods
    {
        get => _methods;
        init => _methods = value ?? [];
    }

    // null: proxy'nin timeout_seconds değeri geçerlidir.
    public int? TimeoutSeconds { get; init; }

    public IReadOnlyList<PolicyDefinition> Policies
    {
        get => _policies;
        init => _policies = value ?? [];
    }

    public IReadOnlyList<string> GlobalPolicies
    {
        get => _globalPolicies;
        init => _globalPolicies = value ?? [];
    }

    /// <summary>SOAP operasyon listesi (FR-5.2, K-045 (b)); null ise endpoint düz passthrough'tur ve alan yazılmaz.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public SoapEndpointSettings? Soap { get; init; }
}

/// <summary>SOAP endpoint'inin ayarları (K-045 (b)).</summary>
public sealed record SoapEndpointSettings
{
    /// <summary>Kabul edilen operasyonlar; listede olmayan action backend'e gitmez.</summary>
    public required IReadOnlyList<SoapOperation> Operations { get; init; }
}

/// <summary>Bir SOAP operasyonu.</summary>
public sealed record SoapOperation
{
    public required string Name { get; init; }

    /// <summary>İsteğin action değeri; boş dize geçerlidir.</summary>
    public required string Action { get; init; }

    /// <summary>
    /// Gövdenin ilk öğesi (<c>{ad-alanı}yerel-ad</c> ya da <c>yerel-ad</c>); yalnız test konsolunun örnek zarfında
    /// kullanılır.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Element { get; init; }
}

/// <summary>Proxy'nin hedef kümesi ve yük dengeleme algoritması.</summary>
public sealed record Upstream
{
    public LoadBalancingAlgorithm LoadBalancing { get; init; } = LoadBalancingAlgorithm.RoundRobin;

    public required IReadOnlyList<Target> Targets { get; init; }

    /// <summary>
    /// Worker başına eşzamanlı istek sınırı (bulkhead, FR-2.7); null ise
    /// <see cref="UpstreamDefaults.MaxConcurrentRequests"/>.
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? MaxConcurrentRequests { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public HealthCheckSettings? HealthCheck { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public CircuitBreakerSettings? CircuitBreaker { get; init; }

    /// <summary>Retry ayarları (FR-2.6); null ise primary yeniden denenmez.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public RetrySettings? Retry { get; init; }

    /// <summary>Bağlantı ayarları (FR-2.7, FR-2.8); null ise tüm alanlar varsayılandır.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ConnectionSettings? Connection { get; init; }

    /// <summary>İstemcinin aynı hedefe bağlanması (FR-2.3, K-042); null ise kapalıdır.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public StickySessionSettings? StickySession { get; init; }

    /// <summary>Sorgu dizesinin iletim kipi (K-042 (n)); null ise .NET'in bugünkü iletimi geçerlidir.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public QueryEncodingMode? QueryEncoding { get; init; }
}

/// <summary>Upstream'deki tek bir hedef adres (FR-2.1).</summary>
public sealed record Target
{
    private int _weight = 1;

    public required string Url { get; init; }

    [JsonIgnore]
    public int Weight
    {
        get => _weight;
        init => _weight = value;
    }

    // Yalnız JSON içindir; bkz. dosya başındaki "Varsayılanlar ve kaynak üreteci".
    [JsonInclude]
    [JsonPropertyName("weight")]
    internal int WeightJson
    {
        get => _weight;
        set => _weight = value;
    }

    public TargetType Type { get; init; } = TargetType.Primary;
}

/// <summary>Snapshot sözlüklerinin ordinal anahtar sıralı, salt okunur kopyaları.</summary>
internal static class OrdinalDictionary
{
    // Değerler olduğu gibi kopyalanır; null değer okuma sırasında FindNullElement'te reddedilir.
    public static IReadOnlyDictionary<string, TValue> Copy<TValue>(IReadOnlyDictionary<string, TValue>? source)
    {
        if (source is null || source.Count == 0)
        {
            return ReadOnlyDictionary<string, TValue>.Empty;
        }

        var sorted = new SortedDictionary<string, TValue>(StringComparer.Ordinal);
        foreach (var (key, value) in source)
        {
            sorted.Add(key, value);
        }

        return new ReadOnlyDictionary<string, TValue>(sorted);
    }
}
