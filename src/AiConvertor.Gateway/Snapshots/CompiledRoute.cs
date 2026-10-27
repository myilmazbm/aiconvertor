using System.Net;
using AiConvertor.Core.Configuration;
using AiConvertor.Gateway.Forwarding;
using AiConvertor.Gateway.Policies;
using AiConvertor.Gateway.Upstreams;
using Yarp.ReverseProxy.Forwarder;

namespace AiConvertor.Gateway.Snapshots;

/// <summary>
/// Rota tablosunun bir endpoint için taşıdığı derlenmiş değer. Değişmezdir; aynı proxy'nin tüm endpoint'leri aynı
/// <see cref="Upstream"/> ve <see cref="ErrorTemplates"/> nesnesini, kendi politikası olmayan endpoint'leri proxy'nin
/// <see cref="Policies"/> zincirini paylaşır.
/// </summary>
internal sealed class CompiledRoute
{
    /// <param name="deadline">
    /// Proxy'nin <c>deadline_seconds</c> değeri; null ise <c>max(UpstreamDefaults.DeadlineSeconds, timeout)</c>.
    /// </param>
    /// <param name="errorCondition">Proxy'nin hata işleme koşulu; null ise <see cref="ErrorCondition.None"/>.</param>
    public CompiledRoute(string proxyId, string basePath, long revision, TimeSpan timeout, UpstreamRuntime upstream,
        PolicyChain? policies = null, ErrorTemplateSet? errorTemplates = null, string? proxyName = null,
        TimeSpan? deadline = null, ErrorCondition? errorCondition = null)
    {
        ArgumentNullException.ThrowIfNull(proxyId);
        ArgumentNullException.ThrowIfNull(basePath);
        ArgumentNullException.ThrowIfNull(upstream);

        ProxyId = proxyId;
        BasePath = basePath;
        Revision = revision;
        Timeout = timeout;
        Upstream = upstream;
        Policies = policies ?? PolicyChain.Empty;
        ErrorTemplates = errorTemplates ?? ErrorTemplateSet.Empty;
        ProxyName = proxyName ?? proxyId;
        ErrorCondition = errorCondition ?? ErrorCondition.None;

        // Varsayılan deadline rotanın zaman aşımından kısa olamaz: M2'de timeout_seconds: 120 olan proxy 60. sn'de 504
        // almaz. Açık verilen değer operatörün kararıdır ve olduğu gibi kalır.
        var defaultDeadline = TimeSpan.FromSeconds(UpstreamDefaults.DeadlineSeconds);
        Deadline = deadline ?? (timeout > defaultDeadline ? timeout : defaultDeadline);

        // Politikasız, yeniden denemesiz rotada deneme tektir. Gövdesiz istekte yanıt beklemesi timeout ile sınırlıdır ve
        // deadline'ı aşamaz; akışlı gövde her yolda deadline dışındadır. İstek başına zamanlayıcı kurulmaz (politikasız
        // yolda ek ayırma yapmama ilkesi).
        NeedsDeadlineTimer = !Policies.IsEmpty || upstream.CanReattempt || Deadline < timeout;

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

    public string BasePath { get; }

    public long Revision { get; }

    /// <summary>Endpoint'in <c>timeout_seconds</c> değeri, yoksa proxy'ninki.</summary>
    public TimeSpan Timeout { get; }

    /// <summary>
    /// İsteğin toplam süre sınırı (FR-2.6): istek aşaması politikaları, denemelerin başlaması, gecikmeler ve yanıt
    /// başlıklarının beklenmesi. Akışlı istek gövdesi backend'e aktarılmaya başlayınca sınır kapanır; aktarım ve sonraki
    /// yanıt beklemesi <see cref="Timeout"/> hareketsizlik sınırına tabidir. Kural: docs/snapshot-bicimi.md → "Deadline".
    /// </summary>
    public TimeSpan Deadline { get; }

    /// <summary>
    /// İstekte deadline zamanlayıcısı kurulur mu: politika zinciri boş değil, upstream yeniden deneyebilir ya da
    /// <see cref="Deadline"/> <see cref="Timeout"/>'tan kısa.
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
    /// İstek yolundan base path'i atar: <c>/orders/x</c> için <c>/x</c>, <c>/orders</c> için boş dize. Base path "/"
    /// ise yol olduğu gibi döner. <paramref name="requestPath"/> bu rotayla eşleşmiş olmalıdır; rota tablosu segment
    /// sınırını garanti ettiği için sonuç ya boştur ya da '/' ile başlar.
    /// </summary>
    public string GetUpstreamPath(string requestPath)
    {
        ArgumentNullException.ThrowIfNull(requestPath);
        return BasePath is "/" ? requestPath : requestPath[BasePath.Length..];
    }
}
