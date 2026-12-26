using System.Net;
using AiConvertor.Core.Configuration;
using AiConvertor.Gateway.Forwarding;
using AiConvertor.Gateway.Policies;
using AiConvertor.Gateway.Upstreams;
using Yarp.ReverseProxy.Forwarder;

namespace AiConvertor.Gateway.Snapshots;

/// <summary>
/// Rota tablosunun bir endpoint ve bir taban yolu için taşıdığı derlenmiş değer. Değişmezdir; aynı proxy'nin tüm rotaları
/// aynı <see cref="Upstream"/> ve <see cref="ErrorTemplates"/> nesnesini, bir endpoint'in taban yollarındaki rotaları aynı
/// <see cref="Policies"/> zincirini, kendi politikası olmayan endpoint'ler proxy'nin zincirini paylaşır.
/// </summary>
internal sealed class CompiledRoute
{
    /// <param name="deadline">
    /// Proxy'nin <c>deadline_seconds</c> değeri; null ise <c>max(UpstreamDefaults.DeadlineSeconds, timeout)</c>.
    /// </param>
    /// <param name="errorCondition">Proxy'nin hata işleme koşulu; null ise <see cref="ErrorCondition.None"/>.</param>
    /// <param name="streamIdleTimeout">Upstream'in <c>connection.stream_idle_timeout_seconds</c> değeri; yoksa null.</param>
    /// <param name="rawPath">Proxy'nin <c>raw_path</c> değeri.</param>
    /// <param name="queryEncoding">
    /// Upstream'in <c>query_encoding</c> değeri; null ise <paramref name="rawPath"/> <c>true</c> iken <c>raw</c>.
    /// </param>
    public CompiledRoute(string proxyId, string basePath, long revision, TimeSpan timeout, UpstreamRuntime upstream,
        PolicyChain? policies = null, ErrorTemplateSet? errorTemplates = null, string? proxyName = null,
        TimeSpan? deadline = null, ErrorCondition? errorCondition = null, TimeSpan? streamIdleTimeout = null,
        bool rawPath = false, QueryEncodingMode? queryEncoding = null)
    {
        ArgumentNullException.ThrowIfNull(proxyId);
        ArgumentNullException.ThrowIfNull(basePath);
        ArgumentNullException.ThrowIfNull(upstream);

        ProxyId = proxyId;
        BasePath = basePath;
        StickyCookiePath = StickyCookie.EncodePath(basePath);
        Revision = revision;
        Timeout = timeout;
        StreamIdleTimeout = streamIdleTimeout;
        Upstream = upstream;
        Policies = policies ?? PolicyChain.Empty;
        ErrorTemplates = errorTemplates ?? ErrorTemplateSet.Empty;
        ProxyName = proxyName ?? proxyId;
        ErrorCondition = errorCondition ?? ErrorCondition.None;
        RawPath = rawPath;
        EncodedBasePath = rawPath ? RawRequestPath.EncodeBasePath(basePath) : null;
        QueryEncoding = queryEncoding ?? (rawPath ? QueryEncodingMode.Raw : null);

        // Varsayılan deadline rotanın zaman aşımından kısa olamaz: M2'de timeout_seconds: 120 olan proxy 60. sn'de 504
        // almaz. Açık verilen değer operatörün kararıdır ve olduğu gibi kalır.
        var defaultDeadline = TimeSpan.FromSeconds(UpstreamDefaults.DeadlineSeconds);
        Deadline = deadline ?? (timeout > defaultDeadline ? timeout : defaultDeadline);

        // Politikasız, yeniden denemesiz rotada deneme tektir. Gövdesiz istekte yanıt beklemesi timeout ile sınırlıdır ve
        // deadline'ı aşamaz; akışlı gövde her yolda deadline dışındadır. İstek başına zamanlayıcı kurulmaz (politikasız
        // yolda ek ayırma yapmama ilkesi). Metodu koruyan yönlendirme rotasında gövde iletimden önce, bulkhead yuvası
        // tutulurken okunur; o okumayı yalnız deadline sınırlar (K-041 (j)). Bağlantı kapısında bekleme de timeout'a
        // dahil değildir; onu yalnız deadline keser (K-042 (i)).
        NeedsDeadlineTimer = !Policies.IsEmpty || upstream.CanReattempt || Deadline < timeout
            || upstream.ClientKey.Options.PreserveRedirectMethod || upstream.MaxConnections is not null;

        // İstek başına ayırma olmasın diye derlemede bir kez kurulur. auto'nun politikası YARP varsayılanıyla aynıdır
        // ama açık yazılır: kütüphane varsayılanı değişirse iletim davranışı sessizce değişmesin. auto'da düz metin
        // http:// hedeflerde istek HTTP/1.1'e düşer. Diğer sürümler kesindir: h2c, http:// hedefte ön bilgili HTTP/2
        // demektir. HTTP/3'ü Outbound Guard handler'ı ayrıca reddeder.
        var (version, policy) = upstream.HttpVersion switch
        {
            BackendHttpVersion.Auto => (HttpVersion.Version20, HttpVersionPolicy.RequestVersionOrLower),
            BackendHttpVersion.Http1 => (HttpVersion.Version11, HttpVersionPolicy.RequestVersionExact),
            BackendHttpVersion.Http2 or BackendHttpVersion.H2c =>
                (HttpVersion.Version20, HttpVersionPolicy.RequestVersionExact),
            _ => throw new ArgumentOutOfRangeException(nameof(upstream), "Backend HTTP version is not defined."),
        };
        RequestConfig = new ForwarderRequestConfig
        {
            ActivityTimeout = timeout,
            Version = version,
            VersionPolicy = policy,
        };
    }

    public string ProxyId { get; }

    /// <summary>Proxy'nin adı; hata şablonunun <c>#{api.name}</c> değeri.</summary>
    public string ProxyName { get; }

    /// <summary>
    /// Rotanın taban yolu: proxy'nin <c>base_path</c>'i ya da <c>client_route.paths</c> öğelerinden biri. Eşleşen rotada
    /// isteğin geldiği taban yoludur.
    /// </summary>
    public string BasePath { get; }

    /// <summary>
    /// Sticky çerezinin <c>Path</c> özniteliği: <see cref="BasePath"/>'in URL kodlu yazımı (K-042 (e)). Ayrık taban yolları
    /// aynı adlı çerezi ezmez.
    /// </summary>
    public string StickyCookiePath { get; }

    public long Revision { get; }

    /// <summary>Endpoint'in <c>timeout_seconds</c> değeri, yoksa proxy'ninki.</summary>
    public TimeSpan Timeout { get; }

    /// <summary>
    /// SSE gövdesinin hareketsizlik sınırı (K-042 (j)); null ise SSE gövdesi de <see cref="Timeout"/>'a tabidir ve gövdeyi
    /// YARP kopyalar.
    /// </summary>
    public TimeSpan? StreamIdleTimeout { get; }

    /// <summary>
    /// İsteğin toplam süre sınırı (FR-2.6): istek aşaması politikaları, denemelerin başlaması, gecikmeler ve yanıt
    /// başlıklarının beklenmesi. Akışlı istek gövdesi backend'e aktarılmaya başlayınca sınır kapanır; aktarım ve sonraki
    /// yanıt beklemesi <see cref="Timeout"/> hareketsizlik sınırına tabidir. Kural: docs/snapshot-bicimi.md → "Deadline".
    /// </summary>
    public TimeSpan Deadline { get; }

    /// <summary>
    /// İstekte deadline zamanlayıcısı kurulur mu: politika zinciri boş değil, upstream yeniden deneyebilir,
    /// <see cref="Deadline"/> <see cref="Timeout"/>'tan kısa, upstream yönlendirmede metodu ve gövdeyi korur
    /// (<c>redirect_preserve_method</c>) ya da upstream'in bağlantı kapısı var (<c>max_connections</c>).
    /// </summary>
    public bool NeedsDeadlineTimer { get; }

    public ForwarderRequestConfig RequestConfig { get; }

    public UpstreamRuntime Upstream { get; }

    /// <summary>Rotanın politika zinciri; politikasız rotada <see cref="PolicyChain.Empty"/>.</summary>
    public PolicyChain Policies { get; }

    /// <summary>Proxy'nin şablonları sistem geneli setin üstüne kurulmuş hata şablonu seti.</summary>
    public ErrorTemplateSet ErrorTemplates { get; }

    /// <summary>
    /// Proxy'nin hata işleme koşulu (FR-2.9); uyan backend yanıtında yanıt aşaması yerine hata aşaması çalışır.
    /// </summary>
    public ErrorCondition ErrorCondition { get; }

    /// <summary>
    /// İstemcinin yazdığı yol baytları backend'e olduğu gibi iletilir (K-042 (k)); istek önce ham yol retlerinden ve kanonik
    /// yolla yapılan ikinci eşleşmeden geçer.
    /// </summary>
    public bool RawPath { get; }

    /// <summary>
    /// <see cref="BasePath"/>'in ham yolla karşılaştırılan kodlu yazımı (<see cref="RawRequestPath.EncodeBasePath"/>);
    /// yalnız <see cref="RawPath"/> rotasında doludur.
    /// </summary>
    public string? EncodedBasePath { get; }

    /// <summary>Sorgunun iletim kipi (K-042 (n)); null ise sorgu bugünkü biçimiyle iletilir.</summary>
    public QueryEncodingMode? QueryEncoding { get; }

    /// <summary>
    /// İstek yolundan <see cref="BasePath"/>'i atar: <c>/orders/x</c> için <c>/x</c>, <c>/orders</c> için boş dize. Base
    /// path "/" ise yol olduğu gibi döner. <paramref name="requestPath"/> bu rotayla eşleşmiş olmalıdır; rota tablosu
    /// segment sınırını garanti ettiği için sonuç ya boştur ya da '/' ile başlar.
    /// </summary>
    public string GetUpstreamPath(string requestPath)
    {
        ArgumentNullException.ThrowIfNull(requestPath);
        return BasePath is "/" ? requestPath : requestPath[BasePath.Length..];
    }
}
