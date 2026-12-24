using System.Net;
using AiConvertor.Core.Configuration;
using AiConvertor.Gateway.Policies;
using AiConvertor.Gateway.Snapshots;
using AiConvertor.Gateway.Tracing;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// İsteğin gateway bağlamı: korelasyon kimliği, trace bağlamı, gerçek istemci adresi ve iletilecek X-Forwarded-*
/// değerleri. İstek başına bir kez, rota eşleşmesinden önce kurulur ve <see cref="HttpContext.Features"/> ile taşınır;
/// böylece 404/405/503 yanıtları ve backend isteği aynı değerleri kullanır.
/// </summary>
internal sealed class GatewayRequestContext
{
    public const string ForwardedHeaderName = "Forwarded";
    public const string ForwardedForHeaderName = "X-Forwarded-For";
    public const string ForwardedProtoHeaderName = "X-Forwarded-Proto";
    public const string ForwardedHostHeaderName = "X-Forwarded-Host";

    // Tutulan bulkhead yuvası: middleware TryEnter'dan sonra yazar. Yuvayı yanıt ön okuması erken, middleware isteğin
    // sonunda bırakır; bayrak Exit'in tam bir kez çağrılmasını sağlar. İstek başına nesne ayrılmaz.
    private Upstreams.ProxyUpstreamState? _upstreamSlot;
    private int _upstreamSlotHeld;

    private GatewayRequestContext(string correlationId, string traceParent, string? traceState, IPAddress? peerIp,
        ClientAddress address, string forwardedProto, string forwardedHost)
    {
        CorrelationId = correlationId;
        TraceParent = traceParent;
        TraceState = traceState;
        PeerIp = peerIp;
        ClientIp = address.ClientIp;
        ForwardedFor = address.ForwardedFor;
        ForwardedProto = forwardedProto;
        ForwardedHost = forwardedHost;
    }

    public string CorrelationId { get; }

    public string TraceParent { get; }

    /// <summary>Yalnız trace sürdürülüyorsa ve gelen <c>tracestate</c> tek değerliyse doludur.</summary>
    public string? TraceState { get; }

    /// <summary>Gerçek TCP peer adresi, özgün haliyle (audit ve log için); bağlantının adresi yoksa null.</summary>
    public IPAddress? PeerIp { get; }

    /// <summary>FR-4.7 ile çözülen istemci adresi; <see cref="ConnectionInfo.RemoteIpAddress"/>'e de yazılır.</summary>
    public IPAddress ClientIp { get; }

    public string ForwardedFor { get; }

    /// <summary>
    /// Güvenilir peer'in istemci hop'una hizalı ve geçerli X-Forwarded-Proto öğesi ya da istemci öğesinin Forwarded
    /// <c>proto=</c> değeri (<c>http</c>/<c>https</c>); aksi halde isteğin kendi şeması.
    /// </summary>
    public string ForwardedProto { get; }

    /// <summary>
    /// Güvenilir peer'in izinli host listesindeki X-Forwarded-Host öğesi ya da Forwarded <c>host=</c> değeri; aksi
    /// halde gelen Host. İstekte Host yoksa boştur ve X-Forwarded-Host iletilmez.
    /// </summary>
    public string ForwardedHost { get; }

    /// <summary>Backend'deki istek yolu; rota bulunduktan sonra atanır. Boşsa hedef önekinin kendisi çağrılır.</summary>
    public string UpstreamPath { get; set; } = "";

    /// <summary>
    /// İstemciye yazılan Gateway ya da politika hata yanıtının kodu (ör. <c>ERR-501</c>); son hazırlanan yanıtınkidir.
    /// Tek yazım yeri <see cref="GatewayErrorWriter.Prepare"/>'dir. Upstream'in kendi yanıtında null'dır. Trafik logu
    /// okur.
    /// </summary>
    public string? ErrorCode { get; set; }

    /// <summary>
    /// İsteğin politika yürütmesi; yalnız rotanın zinciri boş değilse istek aşamasında atanır. Transformer backend isteği
    /// ve yanıt aşamalarını buradan çalıştırır.
    /// </summary>
    public PolicyExecution? Policies { get; set; }

    /// <summary>
    /// İsteğin iz kaydı (K-036 (e)); yalnız izleme açıkken ve rota süzgece uyuyorsa rota bulunduktan sonra atanır.
    /// Null ise hattın hiçbir katmanı iz için iş yapmaz.
    /// </summary>
    public RequestTrace? Trace { get; set; }

    /// <summary>
    /// İsteğin toplam süre sınırı; rota ve yükseltme kararından sonra, istek aşamasından hemen önce atanır. Rota
    /// zamanlayıcı gerektirmiyorsa null'dır ve iptal belirteci <see cref="HttpContext.RequestAborted"/>'tır.
    /// </summary>
    public RequestDeadline? Deadline { get; set; }

    /// <summary>
    /// Retry bütçesi bu istekte bir yeniden denemeyi engelledi; döngü ya da transformer yazar, middleware metriği ve logu
    /// yazar.
    /// </summary>
    public bool RetryBudgetExhausted { get; set; }

    // Rota ve deneme durumu (T-M3-08): UpstreamForwarder her denemeden önce yazar, transformer durum kodlu yanıtı atma
    // kararında okur. Alanlar bu nesnededir; deneme başına ayırma yapılmaz.

    /// <summary>Eşleşen rota; rota bulunduktan sonra atanır.</summary>
    public CompiledRoute? Route { get; set; }

    /// <summary>Süren denemenin numarası (1'den başlar; retry ve failover denemeleri birlikte sayılır).</summary>
    public int AttemptNumber { get; set; }

    /// <summary>Durum kodu tetikleyicisinin ön elemesi: liste boş değil, istek güvenli ve deneme hakkı kalmış.</summary>
    public bool StatusRetryAllowed { get; set; }

    /// <summary>Süren denemenin yeniden deneme için atılan yanıt durumu; atılmadıysa 0.</summary>
    public int DiscardedStatus { get; set; }

    /// <summary>
    /// Süren denemenin kabul edilen (atılmayan) backend yanıtının durumu; transformer yazar. Yanıt kabul edilmediyse 0.
    /// </summary>
    public int AcceptedStatus { get; set; }

    /// <summary>
    /// Akışlı gövdenin sarmalayıcısı: okunmaya başlandığını izler ve ilk okumada <see cref="Deadline"/>'ı kapatır.
    /// Deadline'ı olan ya da yeniden deneyebilen rotada, yanıt ön okuması açıkken her rotada tamponlanmamış gövdede
    /// kurulur; diğer durumlarda null'dır.
    /// </summary>
    public ReplayGuardStream? ReplayGuard { get; set; }

    /// <summary>Son primary denemesinin dengeleyici indeksi; yeni primary denemesi onu atlar. Yoksa -1.</summary>
    public int LastPrimaryIndex { get; set; } = -1;

    /// <summary>Süren denemeden sonra kalan primary deneme hakkı.</summary>
    public int RemainingPrimaryAttempts { get; set; }

    /// <summary>Sıradaki failover hedefinin konumu (<see cref="Upstreams.UpstreamRuntime.TryAcquireFailover"/>).</summary>
    public int FailoverCursor { get; set; }

    /// <summary>
    /// Süren denemenin hedef kirası. UpstreamForwarder her denemenin başında yazar ve deneme sonunda tamamlar. Transformer
    /// kabul ettiği yanıtta yarım açık test iznini <see cref="UpstreamForwarder.SettleProbe"/> ile karara bağlar; kira o
    /// andan sonra Normal izinlidir.
    /// </summary>
    public Upstreams.TargetLease Lease { get; set; }

    /// <summary>
    /// Kirayı yöneten deneme döngüsü; UpstreamForwarder yazar. Döngü dışında (ör. doğrudan transformer testleri)
    /// null'dır.
    /// </summary>
    public UpstreamForwarder? Forwarder { get; set; }

    /// <summary>İstek bulkhead yuvasını hâlâ tutuyorsa yuvanın proxy durumu; tutmuyorsa null.</summary>
    internal Upstreams.ProxyUpstreamState? UpstreamSlot =>
        Volatile.Read(ref _upstreamSlotHeld) == 1 ? _upstreamSlot : null;

    /// <summary>
    /// <see cref="Upstreams.ProxyUpstreamState.TryEnter"/>'in true dönüşünden hemen sonra çağrılır: yuva bu bağlamla
    /// tutulur ve <see cref="ReleaseUpstreamSlot"/> ile bırakılır. Ayırma yapmaz.
    /// </summary>
    internal void HoldUpstreamSlot(Upstreams.ProxyUpstreamState state)
    {
        _upstreamSlot = state;
        Volatile.Write(ref _upstreamSlotHeld, 1);
    }

    /// <summary>
    /// Tutulan yuvayı bırakır (<see cref="Upstreams.ProxyUpstreamState.Exit"/>). İdempotenttir: yanıt ön okuması ve
    /// middleware'in son bloğu ikisi de çağırır, Exit tam bir kez çalışır. Yuva tutulmuyorsa hiçbir şey yapmaz.
    /// </summary>
    internal void ReleaseUpstreamSlot()
    {
        if (Interlocked.Exchange(ref _upstreamSlotHeld, 0) == 1)
        {
            _upstreamSlot!.Exit();
        }
    }

    /// <summary>
    /// Bağlamı kurar, <see cref="HttpContext.Features"/>'a ekler ve çözülen istemci IP'sini
    /// <see cref="ConnectionInfo.RemoteIpAddress"/>'e yazar; sonraki IP tabanlı politikalar ve loglama aynı değeri görür.
    /// Aynı istekte ikinci çağrı mevcut bağlamı döndürür.
    /// </summary>
    public static GatewayRequestContext Create(HttpContext httpContext, IReadOnlyList<IPNetwork> trustedProxies)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        ArgumentNullException.ThrowIfNull(trustedProxies);
        return Create(httpContext, ForwardingSettings.FromTrustedProxies(trustedProxies));
    }

    /// <summary>
    /// Bağlamı ortamın istemci bilgisi ayarlarıyla kurar. Yalnız <see cref="ForwardingSettings.Mode"/>'un seçtiği başlık
    /// okunur; diğeri hiçbir koşulda okunmaz. Güvenilir proxy yalnız birini yönetiyorsa diğeri istemcinin yazdığı
    /// değerdir ve hangisinin güvenilir olduğunu yalnız operatör bilir (FR-4.7).
    /// </summary>
    public static GatewayRequestContext Create(HttpContext httpContext, ForwardingSettings settings)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        ArgumentNullException.ThrowIfNull(settings);

        // İkinci çözüm, RemoteIpAddress artık istemci IP'si olduğu için yanlış peer'le yapılırdı.
        if (httpContext.Features.Get<GatewayRequestContext>() is { } existing)
        {
            return existing;
        }

        var request = httpContext.Request;
        var headers = request.Headers;
        var peer = httpContext.Connection.RemoteIpAddress;
        var host = request.Host.Value ?? "";
        ClientAddress address;
        string forwardedProto;
        string forwardedHost;
        if (settings.Mode == ForwardedHeaderMode.Forwarded)
        {
            address = ClientAddressResolver.ResolveForwarded(peer, headers[ForwardedHeaderName], settings,
                out var selection);
            forwardedProto = selection.Proto ?? request.Scheme;
            forwardedHost = selection.Host ?? host;
        }
        else
        {
            address = ClientAddressResolver.Resolve(peer, headers[ForwardedForHeaderName], settings.TrustedProxies);
            forwardedProto = address.PeerTrusted
                ? ClientAddressResolver.ParseProto(SelectAligned(headers[ForwardedProtoHeaderName],
                    address.ClientHops)) ?? request.Scheme
                : request.Scheme;

            // Gelen X-Forwarded-Host yalnız açık listeyle okunur: yaygın proxy'ler (varsayılan nginx, AWS ALB)
            // istemcinin yazdığı değeri olduğu gibi geçirir ve backend mutlak URL'leri sahte host'la kurardı.
            var selectedHost = address.PeerTrusted && settings.HasTrustedHosts
                ? SelectAligned(headers[ForwardedHostHeaderName], address.ClientHops)
                : default;
            forwardedHost = settings.IsTrustedHost(selectedHost) ? selectedHost.ToString() : host;
        }

        var (traceParent, continued) = TraceContext.Create(headers.TraceParent);
        var context = new GatewayRequestContext(
            Forwarding.CorrelationId.GetOrCreate(headers[Forwarding.CorrelationId.HeaderName]),
            traceParent,
            continued ? SingleNonEmpty(headers.TraceState) : null,
            peer,
            address,
            forwardedProto,
            forwardedHost);

        httpContext.Connection.RemoteIpAddress = address.ClientIp;
        httpContext.Features.Set(context);
        return context;
    }

    /// <summary>
    /// FR-4.7 istemci adresini <see cref="Create(HttpContext, ForwardingSettings)"/> ile aynı kuralla, bağlam kurmadan
    /// çözer: <see cref="HttpContext.Features"/> ve <see cref="ConnectionInfo.RemoteIpAddress"/> değişmez. Hattın
    /// dışındaki ayrılmış yol kaydı içindir. İstemci bilinmiyorsa <see cref="IPAddress.IPv6None"/>.
    /// </summary>
    internal static IPAddress ResolveClientIp(HttpContext httpContext, ForwardingSettings settings)
    {
        var headers = httpContext.Request.Headers;
        var peer = httpContext.Connection.RemoteIpAddress;
        return settings.Mode == ForwardedHeaderMode.Forwarded
            ? ClientAddressResolver.ResolveForwarded(peer, headers[ForwardedHeaderName], settings, out _).ClientIp
            : ClientAddressResolver.Resolve(peer, headers[ForwardedForHeaderName], settings.TrustedProxies).ClientIp;
    }

    private static string? SingleNonEmpty(StringValues values) =>
        values.Count == 1 && !string.IsNullOrEmpty(values[0]) ? values[0] : null;

    /// <summary>
    /// Güvenilir peer'in X-Forwarded-Proto ya da X-Forwarded-Host zincirinden, istemci hop'una sağdan hizalı öğeyi
    /// kırparak seçer: <c>p = min(max(clientHops, 1), n)</c>. Birden çok başlık satırı sırayla birleştirilmiş tek
    /// zincirdir; zincir boşsa boş döner.
    /// </summary>
    private static ReadOnlySpan<char> SelectAligned(StringValues values, int clientHops)
    {
        // XFF gibi sağdan hizalanır (ASP.NET Core ForwardedHeadersMiddleware modeli): istemci hop'unun solundaki
        // öğeleri istemcinin kendisi yazabilir, bu yüzden o öğeler hiç seçilmez.
        var target = Math.Max(clientHops, 1);
        var seen = 0;
        ReadOnlySpan<char> selected = default;
        for (var i = values.Count - 1; i >= 0 && seen < target; i--)
        {
            ReadOnlySpan<char> rest = values[i];
            while (true)
            {
                var comma = rest.LastIndexOf(',');
                selected = rest[(comma + 1)..];
                if (++seen == target || comma < 0)
                {
                    break;
                }

                rest = rest[..comma];
            }
        }

        return selected.Trim();
    }
}
