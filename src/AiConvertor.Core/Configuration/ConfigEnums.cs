using System.Text.Json.Serialization;

namespace AiConvertor.Core.Configuration;

// JSON adları sözleşmedir: yalnız [JsonStringEnumMemberName] ile verilen tam yazım kabul edilir
// (StrictEnumConverter). Üye adını değiştirmek JSON biçimini değiştirmez; JSON adını değiştirmek şema değişikliğidir.
// Snapshot'ta varsayılanı olan enum alanlarının varsayılan üyesi açıkça 0'dır: kaynak üreteci JSON'da bulunmayan
// init-only alana default(T) atar (bkz. ConfigSnapshot.cs).

/// <summary>Ortam tipi (MR-4).</summary>
[JsonConverter(typeof(StrictEnumConverter<EnvironmentType>))]
public enum EnvironmentType
{
    [JsonStringEnumMemberName("test")]
    Test,

    [JsonStringEnumMemberName("production")]
    Production,
}

/// <summary>Ortamdaki Worker'ların istemcilere açtığı dinleyici protokol ailesi (MR-4).</summary>
[JsonConverter(typeof(StrictEnumConverter<ProtocolFamily>))]
public enum ProtocolFamily
{
    [JsonStringEnumMemberName("http")]
    Http,

    [JsonStringEnumMemberName("grpc")]
    Grpc,

    [JsonStringEnumMemberName("http_ws")]
    HttpWs,
}

/// <summary>Gateway'in backend'e yazdığı istemci bilgisi başlığının biçimi (FR-4.7).</summary>
[JsonConverter(typeof(StrictEnumConverter<ForwardedHeaderMode>))]
public enum ForwardedHeaderMode
{
    [JsonStringEnumMemberName("x_forwarded_for")]
    XForwardedFor = 0,

    [JsonStringEnumMemberName("forwarded")]
    Forwarded = 1,
}

/// <summary>Proxy türü.</summary>
[JsonConverter(typeof(StrictEnumConverter<ProxyType>))]
public enum ProxyType
{
    [JsonStringEnumMemberName("rest")]
    Rest = 0,

    /// <summary>SOAP 1.1 ve 1.2 passthrough'u (FR-5.2, K-045 (a)).</summary>
    [JsonStringEnumMemberName("soap")]
    Soap = 1,
}

/// <summary>Proxy'nin kullanım tipi (FR-1.4, <c>proxies[].metadata.usage</c>). Trafik davranışı yoktur.</summary>
[JsonConverter(typeof(StrictEnumConverter<ProxyUsage>))]
public enum ProxyUsage
{
    /// <summary>Yayıncı.</summary>
    [JsonStringEnumMemberName("publisher")]
    Publisher = 0,

    /// <summary>Tüketici.</summary>
    [JsonStringEnumMemberName("consumer")]
    Consumer = 1,
}

/// <summary>Proxy'nin paylaşım tipi (FR-1.4, <c>proxies[].metadata.sharing</c>). Trafik davranışı yoktur.</summary>
[JsonConverter(typeof(StrictEnumConverter<ProxySharing>))]
public enum ProxySharing
{
    /// <summary>İç.</summary>
    [JsonStringEnumMemberName("internal")]
    Internal = 0,

    /// <summary>Dış.</summary>
    [JsonStringEnumMemberName("external")]
    External = 1,
}

/// <summary>Endpoint yolunun eşleşme biçimi.</summary>
[JsonConverter(typeof(StrictEnumConverter<PathMatchType>))]
public enum PathMatchType
{
    [JsonStringEnumMemberName("path")]
    Path = 0,

    [JsonStringEnumMemberName("regex")]
    Regex = 1,

    /// <summary>Yalnız yolun kendisi; alt yol eşleşmez (K-040 (b)).</summary>
    [JsonStringEnumMemberName("exact")]
    Exact = 2,
}

/// <summary>Upstream yük dengeleme algoritması.</summary>
[JsonConverter(typeof(StrictEnumConverter<LoadBalancingAlgorithm>))]
public enum LoadBalancingAlgorithm
{
    [JsonStringEnumMemberName("round_robin")]
    RoundRobin = 0,

    [JsonStringEnumMemberName("weighted")]
    Weighted,

    [JsonStringEnumMemberName("random")]
    Random,
}

/// <summary>Hedef (adres) tipi (FR-2.1).</summary>
[JsonConverter(typeof(StrictEnumConverter<TargetType>))]
public enum TargetType
{
    [JsonStringEnumMemberName("primary")]
    Primary = 0,

    [JsonStringEnumMemberName("failover_only")]
    FailoverOnly,

    [JsonStringEnumMemberName("canary")]
    Canary,

    [JsonStringEnumMemberName("mirror")]
    Mirror,
}

/// <summary>Devre kesici eşiğinin tipi (FR-2.4).</summary>
[JsonConverter(typeof(StrictEnumConverter<CircuitThresholdType>))]
public enum CircuitThresholdType
{
    [JsonStringEnumMemberName("count")]
    Count = 0,

    [JsonStringEnumMemberName("percent")]
    Percent = 1,
}

/// <summary>Upstream yanıtının hata sayılma koşulu (FR-2.9).</summary>
[JsonConverter(typeof(StrictEnumConverter<ErrorHandlingType>))]
public enum ErrorHandlingType
{
    /// <summary>Durumu 400–599 olan yanıt hata sayılır.</summary>
    [JsonStringEnumMemberName("default")]
    Default = 0,

    /// <summary>Yalnız <c>statuses</c> listesindeki durumlar hata sayılır.</summary>
    [JsonStringEnumMemberName("status_list")]
    StatusList = 1,

    /// <summary><c>condition</c> ağacı tutan yanıt hata sayılır (K-043 (m)).</summary>
    [JsonStringEnumMemberName("condition")]
    Condition = 2,
}

/// <summary>Koşul yaprağının okuduğu değer (FR-4.5, K-043 (e)). Alanın varsayılanı bir üye değildir.</summary>
[JsonConverter(typeof(StrictEnumConverter<ConditionSource>))]
public enum ConditionSource
{
    [JsonStringEnumMemberName("method")]
    Method = 0,

    /// <summary>Rota eşleşmesinin çözülmüş yolu; sorgu dizesi yoktur.</summary>
    [JsonStringEnumMemberName("path")]
    Path = 1,

    /// <summary>İstemcinin gönderdiği başlık.</summary>
    [JsonStringEnumMemberName("header")]
    Header = 2,

    /// <summary>İstemcinin gönderdiği sorgu parametresi.</summary>
    [JsonStringEnumMemberName("query")]
    Query = 3,

    /// <summary>Gerçek istemci adresi (FR-4.7).</summary>
    [JsonStringEnumMemberName("client_ip")]
    ClientIp = 4,

    [JsonStringEnumMemberName("time")]
    Time = 5,

    /// <summary>İstek gövdesinin JSON alanı.</summary>
    [JsonStringEnumMemberName("body")]
    Body = 6,

    [JsonStringEnumMemberName("environment")]
    Environment = 7,

    [JsonStringEnumMemberName("proxy_id")]
    ProxyId = 8,

    [JsonStringEnumMemberName("consumer_id")]
    ConsumerId = 9,

    /// <summary>Backend yanıtının durumu; yalnız hata koşulunda.</summary>
    [JsonStringEnumMemberName("response_status")]
    ResponseStatus = 10,

    /// <summary>Backend yanıtının başlığı; yalnız hata koşulunda.</summary>
    [JsonStringEnumMemberName("response_header")]
    ResponseHeader = 11,
}

/// <summary>Koşul yaprağının işleci (K-043 (d)). Alanın varsayılanı bir üye değildir.</summary>
[JsonConverter(typeof(StrictEnumConverter<ConditionOperator>))]
public enum ConditionOperator
{
    [JsonStringEnumMemberName("equals")]
    Equal = 0,

    /// <summary><see cref="Equal"/>'ın tersi; değer yoksa doğrudur.</summary>
    [JsonStringEnumMemberName("not_equals")]
    NotEqual = 1,

    [JsonStringEnumMemberName("contains")]
    Contains = 2,

    [JsonStringEnumMemberName("starts_with")]
    StartsWith = 3,

    [JsonStringEnumMemberName("ends_with")]
    EndsWith = 4,

    [JsonStringEnumMemberName("in")]
    In = 5,

    /// <summary>Değerin bir bölümü desene uyar.</summary>
    [JsonStringEnumMemberName("matches")]
    Matches = 6,

    [JsonStringEnumMemberName("exists")]
    Exists = 7,

    [JsonStringEnumMemberName("cidr")]
    Cidr = 8,

    /// <summary>Zaman aralığının içinde.</summary>
    [JsonStringEnumMemberName("within")]
    Within = 9,

    [JsonStringEnumMemberName("less_than")]
    LessThan = 10,

    [JsonStringEnumMemberName("less_or_equal")]
    LessOrEqual = 11,

    [JsonStringEnumMemberName("greater_than")]
    GreaterThan = 12,

    [JsonStringEnumMemberName("greater_or_equal")]
    GreaterOrEqual = 13,
}

/// <summary>Zaman koşulunun günü (K-043 (e)).</summary>
[JsonConverter(typeof(StrictEnumConverter<ConditionDay>))]
public enum ConditionDay
{
    [JsonStringEnumMemberName("mon")]
    Monday = 0,

    [JsonStringEnumMemberName("tue")]
    Tuesday = 1,

    [JsonStringEnumMemberName("wed")]
    Wednesday = 2,

    [JsonStringEnumMemberName("thu")]
    Thursday = 3,

    [JsonStringEnumMemberName("fri")]
    Friday = 4,

    [JsonStringEnumMemberName("sat")]
    Saturday = 5,

    [JsonStringEnumMemberName("sun")]
    Sunday = 6,
}

/// <summary>Retry gecikmesinin tipi (FR-2.6).</summary>
[JsonConverter(typeof(StrictEnumConverter<BackoffType>))]
public enum BackoffType
{
    /// <summary>Her denemeden önce <c>delay_ms</c> kadar beklenir.</summary>
    [JsonStringEnumMemberName("fixed")]
    Fixed = 0,

    /// <summary>Gecikme her denemede <c>multiplier</c> ile çarpılır ve <c>max_delay_ms</c> ile sınırlanır.</summary>
    [JsonStringEnumMemberName("exponential")]
    Exponential = 1,
}

/// <summary>Upstream bağlantı havuzunun tipi (FR-2.7).</summary>
[JsonConverter(typeof(StrictEnumConverter<ConnectionPoolType>))]
public enum ConnectionPoolType
{
    /// <summary>Aynı bağlantı ayarlarını taşıyan upstream'ler genel havuzu paylaşır.</summary>
    [JsonStringEnumMemberName("shared")]
    Shared = 0,

    /// <summary>Proxy'nin upstream'i başka proxy'lerle paylaşılmayan kendi havuzunu kullanır.</summary>
    [JsonStringEnumMemberName("dedicated")]
    Dedicated = 1,

    /// <summary>Bağlantı yeniden kullanılmaz.</summary>
    [JsonStringEnumMemberName("none")]
    None = 2,
}

/// <summary>Backend'e konuşulan HTTP sürümü (FR-2.8).</summary>
[JsonConverter(typeof(StrictEnumConverter<BackendHttpVersion>))]
public enum BackendHttpVersion
{
    /// <summary>HTTPS'te ALPN ile HTTP/2 ya da HTTP/1.1, HTTP'de HTTP/1.1.</summary>
    [JsonStringEnumMemberName("auto")]
    Auto = 0,

    [JsonStringEnumMemberName("http1")]
    Http1 = 1,

    /// <summary>Yalnız HTTPS hedeflerle; ALPN ile HTTP/2.</summary>
    [JsonStringEnumMemberName("http2")]
    Http2 = 2,

    /// <summary>Yalnız HTTP hedeflerle; ön bilgili (prior knowledge) açık metin HTTP/2.</summary>
    [JsonStringEnumMemberName("h2c")]
    H2c = 3,
}

/// <summary>İstemcinin aynı hedefe bağlanma yöntemi (FR-2.3, K-042 (a)). Alan zorunludur; varsayılanı yoktur.</summary>
[JsonConverter(typeof(StrictEnumConverter<StickySessionType>))]
public enum StickySessionType
{
    /// <summary>İmzalı çerez; çerez yoksa olağan dengeleyici seçer.</summary>
    [JsonStringEnumMemberName("cookie")]
    Cookie = 0,

    /// <summary>İstemci adresinin karması.</summary>
    [JsonStringEnumMemberName("ip_hash")]
    IpHash = 1,

    /// <summary>İmzalı çerez; çerez yoksa istemci adresinin karması.</summary>
    [JsonStringEnumMemberName("hybrid")]
    Hybrid = 2,
}

/// <summary>Sorgu dizesinin backend'e iletim kipi (K-042 (n)). Yazılmamış alanın varsayılanı bir üye değildir.</summary>
[JsonConverter(typeof(StrictEnumConverter<QueryEncodingMode>))]
public enum QueryEncodingMode
{
    /// <summary>Bayt eşit iletim.</summary>
    [JsonStringEnumMemberName("raw")]
    Raw = 0,

    /// <summary>RFC 3986 §6.2.2 normalleştirmesi.</summary>
    [JsonStringEnumMemberName("rfc3986")]
    Rfc3986 = 1,

    /// <summary><c>application/x-www-form-urlencoded</c> yazımı.</summary>
    [JsonStringEnumMemberName("standard")]
    Standard = 2,
}

/// <summary>HTTPS trafik dinleyicisinin istemci sertifikası isteme kipi (K-031 (a)).</summary>
[JsonConverter(typeof(StrictEnumConverter<ClientCertificateMode>))]
public enum ClientCertificateMode
{
    /// <summary>İstemci sertifikası istenmez.</summary>
    [JsonStringEnumMemberName("none")]
    None = 0,

    /// <summary>İstemci sertifikası istenir ama zorunlu değildir; zorunluluğu politika (ör. <c>mtls</c>) uygular.</summary>
    [JsonStringEnumMemberName("optional")]
    Optional = 1,
}
