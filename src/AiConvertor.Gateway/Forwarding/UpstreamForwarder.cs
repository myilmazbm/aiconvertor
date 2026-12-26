using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using AiConvertor.Gateway.Snapshots;
using AiConvertor.Gateway.Upstreams;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging;
using Yarp.ReverseProxy.Forwarder;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>İletimin sonucu; hata yanıtını middleware yazar.</summary>
/// <param name="Error">Son denemenin YARP hatası.</param>
/// <param name="Exception">Son denemenin hata özelliğindeki istisna; yoksa null.</param>
/// <param name="Destination">Son denemenin hedef adresi; hedef yoksa null.</param>
/// <param name="Kind">Son denemenin sınıfı.</param>
/// <param name="Attempts">Yapılan deneme sayısı.</param>
/// <param name="NoTarget">İlk denemede hiçbir hedef izin vermedi (ERR-305); backend çağrılmadı.</param>
/// <param name="DiscardedWithoutTarget">Son yanıt yeniden deneme için atıldı ama yeni deneme yapılamadı (ERR-301).</param>
/// <param name="PoolWaitTimedOut">
/// Son deneme hedefin bağlantı kapısında süresinde yer alamadı (ERR-307); istek o hedefe gönderilmedi.
/// </param>
internal readonly record struct ForwardResult(ForwarderError Error, Exception? Exception, string? Destination,
    UpstreamAttemptKind Kind, int Attempts, bool NoTarget, bool DiscardedWithoutTarget, bool PoolWaitTimedOut = false);

/// <summary>
/// Upstream'e iletimin deneme döngüsü (FR-2.1, FR-2.6): hedef seçimi, bağlantı kapısı (FR-2.7), iletim, sınıflandırma,
/// hedef durumu ve güvenlik kuralıyla, retry bütçesi ve deadline içinde yeniden deneme ya da failover. Kurallar
/// docs/snapshot-bicimi.md → "Yeniden deneme ve failover", "Deadline, retry bütçesi ve bulkhead", "Bağlantı kapısı".
/// Anahtarsız POST backend'e iletildikten sonra ikinci kez gönderilmez; okunmaya başlanmış akışlı gövde yeniden
/// gönderilmez. Durumsuzdur; tek örnek tüm isteklerde paylaşılır.
/// </summary>
internal sealed partial class UpstreamForwarder
{
    // Belgelenen sınırdır (docs/snapshot-bicimi.md "Erken yanıt"). Ölçümde 128 KiB ve altında kopma yanıtı silmedi.
    private const long LargeBodyBytes = 64 * 1024;

    // Belgelenen tabandır (docs/snapshot-bicimi.md "İstek başlığı sınırı"); ölçülmedi, seçimdir. Daha küçük isteği başlık
    // sınırıyla reddeden HTTP/2 hedef bozuktur ve suçlanır.
    private const int NeutralRequestHeaderBytes = 1024;

    // RFC 9113 §6.5.2: başlık listesinin boyutunda her satırın sabit payı.
    private const int HeaderLineOverhead = 32;

    private readonly IHttpForwarder _forwarder;
    private readonly GatewayHttpClient _client;
    private readonly GatewayHttpTransformer _transformer;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<UpstreamForwarder> _logger;
    private readonly GatewayMetrics? _metrics;

    /// <param name="metrics">
    /// <c>circuit_open_capped</c> sayacının yazıldığı ölçümler; DI tekil örneği verir. Null ise (yalnız testler) sayaç
    /// yazılmaz, Warning yine yazılır.
    /// </param>
    public UpstreamForwarder(IHttpForwarder forwarder, GatewayHttpClient client, GatewayHttpTransformer transformer,
        TimeProvider timeProvider, ILogger<UpstreamForwarder> logger, GatewayMetrics? metrics = null)
    {
        ArgumentNullException.ThrowIfNull(forwarder);
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(transformer);
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentNullException.ThrowIfNull(logger);
        _forwarder = forwarder;
        _client = client;
        _transformer = transformer;
        _timeProvider = timeProvider;
        _logger = logger;
        _metrics = metrics;
    }

    /// <summary>
    /// İsteği iletir; başarısız ve uygun denemeden sonra gecikmeyi bekler ve yeni hedefle yeniden dener. Her yeni deneme
    /// retry bütçesinden bir birim alır ve gecikmesi deadline'a sığmalıdır (<see cref="GatewayRequestContext.Deadline"/>).
    /// YARP'a deadline belirteci verilir. <paramref name="cancellationToken"/> isteğin deadline belirteci (yoksa istemci
    /// iptali) olmalıdır: gecikme ve kapı beklemesi onunla kesilir ve iptalinden sonra yeni deneme başlamaz
    /// (<see cref="OperationCanceledException"/>). Kapıda süresi dolan istek yeniden denenmez. Hata yanıtı yazmaz.
    /// </summary>
    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    public async ValueTask<ForwardResult> ForwardAsync(HttpContext httpContext, GatewayRequestContext context,
        CompiledRoute route, CancellationToken cancellationToken)
    {
        var upstream = route.Upstream;
        var retry = upstream.RetryPolicy;
        var deadline = context.Deadline;

        // YARP istemci iptalini kendisi izler; ona yalnız deadline belirteci verilir, deadline'sız rotada ek bağlama yoktur.
        var sendToken = deadline?.Token ?? CancellationToken.None;
        var cursor = 0;

        // Sticky tercihi istek başına bir kez hesaplanır ve her denemede geçerlidir (K-042 (a), (c)): geçerli çerezin hedefi,
        // yoksa adres karması; ikisi de yoksa -1'dir. İstek aşaması bitmiştir: politikanın yazdığı Cookie okunur. Geçersiz
        // çerez isteği reddettirmez.
        var now = _timeProvider.GetUtcNow();
        if (upstream.StickyCookie is { } stickyCookie
            && stickyCookie.TryRead(httpContext.Request.Headers.Cookie, now, out var stickyTarget, out var expiresAt))
        {
            context.StickyTarget = stickyTarget;
            context.StickyExpiresAt = expiresAt;
        }

        var preferred = context.StickyTarget >= 0
            ? context.StickyTarget
            : upstream.GetPreferredPrimary(context.ClientIp);

        // Yarım açık test izninin süresine rotanın etkin zaman aşımı girer (T-M11b-13); derleme onu her rotada yazar.
        var timeout = route.RequestConfig.ActivityTimeout.GetValueOrDefault();
        if (!upstream.TryAcquirePrimary(now, -1, preferred, out var lease, timeout)
            && !upstream.TryAcquireFailover(ref cursor, now, out lease, timeout))
        {
            return new ForwardResult(ForwarderError.None, null, null, default, 0, NoTarget: true, false);
        }

        // Sarmalayıcı akışlı gövdenin okunmaya başlandığını tekrar oynatılabilirlik için izler ve ilk okumada deadline'ı
        // kapatır: gövde aktarımı deadline dışındadır. Yanıt ön okuması açıksa ya da rotanın SSE sınırı varsa gövdenin
        // sonunu da izler: ikisi de yalnız istek gövdesi bitince çalışır (9cG-2, K-042 (j)). Bunlar yokken deadline'sız,
        // yeniden denemesiz rotada kurulmaz ve ayırma yapmaz.
        var canReattempt = upstream.CanReattempt;
        var tracksEnd = _transformer.ReadsAhead || route.StreamIdleTimeout is not null;
        if ((canReattempt || deadline is not null || tracksEnd) && HasBody(httpContext)
            && !httpContext.Request.Body.CanSeek)
        {
            httpContext.Request.Body = context.ReplayGuard =
                new ReplayGuardStream(httpContext.Request.Body, deadline, trackEnd: tracksEnd);
        }

        var maxPrimaryAttempts = 1 + retry.Count;
        var primaryAttempts = 0;
        bool? safe = null;
        context.Forwarder = this;

        // İz: upstream span'i ilk denemenin başında başlar. Kabul edilen yanıtta transformer onu completed bitirir;
        // döngü kabul edilen yanıtsız biterse (iletim hatası, atılan yanıt, iptal) finally failed bitirir.
        context.Trace?.StartUpstream();
        try
        {
            for (var attempt = 1; ; attempt++)
            {
                if (lease.PrimaryIndex >= 0)
                {
                    primaryAttempts++;
                    context.LastPrimaryIndex = lease.PrimaryIndex;
                }

                context.AttemptNumber = attempt;
                context.RemainingPrimaryAttempts = maxPrimaryAttempts - primaryAttempts;
                context.FailoverCursor = cursor;
                context.DiscardedStatus = 0;
                context.AcceptedStatus = 0;
                context.StatusRetryAllowed = canReattempt && !retry.Statuses.IsEmpty
                    && (context.RemainingPrimaryAttempts > 0 || cursor < upstream.Failovers.Count)
                    && (safe ??= IsSafe(httpContext.Request));

                ForwarderError error;
                Exception? exception = null;
                UpstreamAttemptKind kind;
                var outcome = TargetOutcome.None;
                var hookCanceled = false;
                var headerLimitExceeded = false;
                try
                {
                    // Transformer kabul ettiği yanıtta yarım açık test iznini bağlamdaki kira üzerinden karara bağlar.
                    context.Lease = lease;

                    // Bağlantı kapısı (K-042 (i)): süre dolması ve iptal burada biter, kira aşağıda sonuçsuz (None)
                    // tamamlanır ve hedef suçlanmaz. İptal, M-7'nin kanca iptali değildir; bu yüzden iç try'ın dışındadır.
                    if (upstream.GetConnectionGate(lease) is { } gate)
                    {
                        if (!await gate.AcquireAsync(upstream.PoolWaitTimeout, cancellationToken).ConfigureAwait(false))
                        {
                            return new ForwardResult(ForwarderError.None, null, lease.Url, default, attempt, false, false,
                                PoolWaitTimedOut: true);
                        }

                        context.HoldConnection(gate);

                        // Yer verildiği anda iptal edilen istek gönderilmez; yer aşağıda bırakılır.
                        cancellationToken.ThrowIfCancellationRequested();
                    }

                    // Kira iletim (yanıt gövdesi dahil) bitene kadar tutulur: takasla emekli olan profilin invoker'ı
                    // uçuştaki istekte kapatılmaz.
                    using var client = _client.Acquire(upstream.ClientKey);
                    try
                    {
                        error = await _forwarder
                            .SendAsync(httpContext, lease.Url, client.Invoker, route.RequestConfig, _transformer,
                                sendToken)
                            .ConfigureAwait(false);
                    }
                    catch (OperationCanceledException canceled) when (!httpContext.RequestAborted.IsCancellationRequested)
                    {
                        // M-7: backend isteği kancası kendi belirteciyle (YARP'ın etkinlik zaman aşımı ya da deadline) iptal
                        // oldu ve YARP istisnayı taşıdı; istek backend'e gönderilmedi.
                        (error, exception, hookCanceled) = (ForwarderError.RequestTimedOut, canceled, true);
                    }

                    if (error != ForwarderError.None && exception is null)
                    {
                        exception = httpContext.Features.Get<IForwarderErrorFeature>()?.Exception;
                    }

                    // M-7: yanıt kancası kendi belirteciyle iptal oldu; YARP bunu yanıt başlığı hatası olarak bildirir.
                    hookCanceled |= error == ForwarderError.ResponseHeaders && context.Policies?.Failure is null
                        && UpstreamAttempt.FindException<OperationCanceledException>(exception) is not null;
                    if (context.StreamCopy is { Result: not StreamingCopyResult.Completed } copy)
                    {
                        // Kopyalayıcının sonucu RequestAborted'dan önce gelir: sınır yazmada dolduysa bağlantıyı Kestrel
                        // kesmiştir ve bu istemci iptali değildir.
                        (kind, error) = UpstreamAttempt.FromStreamCopy(copy.Result);
                        exception = copy.Exception;
                    }
                    else
                    {
                        var clientAborted = httpContext.RequestAborted.IsCancellationRequested;
                        var deadlineExpired = deadline?.IsExpired == true;
                        kind = hookCanceled && !clientAborted
                            ? deadlineExpired ? UpstreamAttemptKind.DeadlineExceeded : UpstreamAttemptKind.Timeout
                            : UpstreamAttempt.Classify(error, exception, httpContext.Response.StatusCode, clientAborted,
                                deadlineExpired);
                    }

                    // Politika hatası ve kanca iptali hedefin sağlığı hakkında bilgi vermez. Atılmış 5xx yanıt
                    // başarısızlıktır; atılmış 4xx hedefin sağlığı hakkında bilgi vermez (istemcinin davranışıyla
                    // oluşabilir). failure_statuses dışındaki 5xx yalnız pasif sağlık için hatadır (3G-5). Hedefin
                    // suçlanamadığı iletim hatası da sonuçsuzdur (T-M11-10, T-M11b-12, T-M11b-14).
                    headerLimitExceeded = error != ForwarderError.None
                        && (UpstreamAttempt.ExceedsResponseHeaderLimit(exception)
                            || (UpstreamAttempt.ExceedsRequestHeaderLimit(error, exception)
                                && RequestHeaderSize(httpContext.Request) >= NeutralRequestHeaderBytes));
                    if (context.Policies?.Failure is null && !hookCanceled && !headerLimitExceeded
                        && !UpstreamAttempt.IsTargetNeutral(error, context.AcceptedStatus, exception,
                            error != ForwarderError.None && HasLargeBody(httpContext)))
                    {
                        // Başlığı istemciye yazılamayan ve istek gövdesi okunmadan verilen 5xx, atılmış ve temiz 5xx ile
                        // aynı kurala uyar.
                        var answered = error is ForwarderError.ResponseHeaders or ForwarderError.RequestBodyDestination
                            && context.AcceptedStatus >= 500
                                ? context.AcceptedStatus
                                : context.DiscardedStatus;
                        outcome = answered == 0
                            || kind is UpstreamAttemptKind.ClientSide or UpstreamAttemptKind.DeadlineExceeded
                                ? UpstreamAttempt.ToOutcome(kind, httpContext.Response.StatusCode,
                                    upstream.CircuitFailureStatuses)
                                : answered >= 500
                                    ? UpstreamAttempt.ToOutcome(UpstreamAttemptKind.ServerError, answered,
                                        upstream.CircuitFailureStatuses)
                                    : TargetOutcome.None;
                    }
                }
                finally
                {
                    // Kapı yeniden deneme gecikmesinde tutulmaz. Yanıt ön okuması yeri önceden bırakmış olabilir.
                    context.ReleaseConnection();

                    // Lease her yolda tam bir kez tamamlanır; istisnada sonuç None'dır. Bağlamdaki kira, yanıt kabulünde
                    // Normal izne çevrilmiş olabilir: sonuç o zaman yalnız pasif sayaca ve devre penceresine işlenir.
                    var completed = context.Lease;
                    context.Lease = default;
                    CompleteLease(upstream, completed, outcome);
                }

                var discarded = context.DiscardedStatus != 0;
                if (canReattempt && kind == UpstreamAttemptKind.Success && !discarded)
                {
                    // Bütçenin oranı yalnız yeniden deneyebilen rotaların başarılarından hesaplanır.
                    upstream.ProxyState.RecordSuccess(_timeProvider.GetUtcNow());
                }

                // Karar RetryPolicy.CanAttemptAgain'dedir (3M-4): uygunluk, tekrar oynatılabilirlik, aday hedef, deadline ve
                // bütçe. Dolacağı bilinen bekleme başlatılmaz; atılmış yanıtın birimini transformer atma kararında aldı.
                // Bağlamdaki deneme numarası, kalan hak ve failover konumu bu turun başında yazıldı ve değişmedi. Kabul
                // edilen akış (SSE, indirme) ilk bayttan önce kopsa da yeniden denenmez (K-042 (j)).
                // Kurulamayan istek (RequestCreation) her hedefte aynı hatayı verir; o da yeniden denenmez. Başlık sınırını
                // aşan istek ve yanıt da yeniden denenmez: istemcinin ürettiği aşım öteki hedeflere taşınmaz. Tam gelen
                // erken yanıt geçerlidir; gövdesizse henüz başlamamıştır ve yeni deneme onu silerdi.
                var result = new ForwardResult(error, exception, lease.Url, kind, attempt, false, discarded);
                if (!canReattempt
                    || hookCanceled
                    || context.Policies?.Failure is not null
                    || error == ForwarderError.RequestCreation
                    || context.StreamClass != ResponseStreamClass.None
                    || headerLimitExceeded
                    || UpstreamAttempt.IsAnsweredUpload(error, context.AcceptedStatus, exception)
                    || kind is UpstreamAttemptKind.ClientSide or UpstreamAttemptKind.DeadlineExceeded
                    || httpContext.Response.HasStarted
                    || !retry.CanAttemptAgain(upstream, httpContext, context, kind, 0, discarded,
                        safe ??= IsSafe(httpContext.Request), now = _timeProvider.GetUtcNow()))
                {
                    return result;
                }

                var delay = retry.DelayBefore(attempt);
                if (delay > TimeSpan.Zero)
                {
                    await Task.Delay(delay, _timeProvider, cancellationToken).ConfigureAwait(false);
                }

                // İstemci gittiyse ya da deadline dolduysa yeni deneme başlamaz.
                cancellationToken.ThrowIfCancellationRequested();

                // Tekrar oynatılabilirlik yeni denemeden hemen önce, sonuç türünden bağımsız olarak yeniden denetlenir.
                now = _timeProvider.GetUtcNow();
                TargetLease next;
                if (!IsReplayable(httpContext, context)
                    || (!(primaryAttempts < maxPrimaryAttempts
                            && upstream.TryAcquirePrimary(now, context.LastPrimaryIndex, preferred, out next, timeout))
                        && !upstream.TryAcquireFailover(ref cursor, now, out next, timeout)))
                {
                    return result;
                }

                // Yeni denemenin kirası, döngünün bir sonraki turundaki try'a girene dek burada korunur. Hazırlıktan taşan
                // istisna (ör. log sağlayıcısı) kirayı sonuçsuz tamamlar; yoksa yarım açık test izni bırakılmaz ve hedef,
                // iznin süresi dolana dek kullanılamaz.
                try
                {
                    if (_logger.IsEnabled(LogLevel.Debug))
                    {
                        // Yol ve sorgu loga yazılmaz (MR-11); atılmış yanıtta sınıf yerine durum kodu yazılır.
                        LogAttemptFailed(_logger, attempt, new Uri(lease.Url).Authority,
                            discarded ? context.DiscardedStatus.ToString(CultureInfo.InvariantCulture) : kind.ToString(),
                            route.ProxyId, context.CorrelationId, GatewayTrafficMiddleware.TraceId(context));
                    }

                    // Önceki denemenin durumu, başlıkları ve hata özelliği yeni denemeye taşınmaz; YARP 200 olmayan durumu
                    // "yanıt üretildi" sayıp iletmezdi.
                    httpContext.Response.Clear();
                    httpContext.Features.Set<IForwarderErrorFeature>(null);
                    if (httpContext.Request.Body is { CanSeek: true } body)
                    {
                        body.Position = 0;
                    }
                }
                catch
                {
                    CompleteLease(upstream, next, TargetOutcome.None);
                    throw;
                }

                lease = next;
            }
        }
        finally
        {
            context.Trace?.EndUpstream(context.AttemptNumber, completed: false);
        }
    }

    /// <summary>
    /// Gövde yeniden gönderilebilir mi: gövdesiz istek, konumlanabilir (tamponlanmış) gövde ya da okunmaya başlanmamış
    /// akışlı gövde. Her denetimde yeniden hesaplanır.
    /// </summary>
    internal static bool IsReplayable(HttpContext httpContext, GatewayRequestContext context)
    {
        if (!HasBody(httpContext))
        {
            return true;
        }

        var body = httpContext.Request.Body;
        return body.CanSeek
            || (context.ReplayGuard is { ReadStarted: false } guard && ReferenceEquals(body, guard));
    }

    /// <summary>
    /// <paramref name="delay"/>'den sonra başlayacak deneme deadline'a sığar mı: deadline yok ya da dolmamış ve
    /// <c>now + delay &lt; ExpiresAt</c>.
    /// </summary>
    internal static bool FitsDeadline(RequestDeadline? deadline, DateTimeOffset now, TimeSpan delay) =>
        deadline is null || (!deadline.IsExpired && now + delay < deadline.ExpiresAt);

    /// <summary>İstek gövde taşıyabilir: <c>Content-Length</c> 0 değil ve sunucu gövdesiz isteği bildirmedi.</summary>
    internal static bool HasBody(HttpContext httpContext) =>
        httpContext.Request.ContentLength != 0
        && httpContext.Features.Get<IHttpRequestBodyDetectionFeature>() is not { CanHaveBody: false };

    /// <summary>
    /// İstek gövdesi yazılırken hedefin kopmasını yazma yerine yanıt okuması görebilir: gövde uzunluğu bildirilmemiş ya da
    /// en az <see cref="LargeBodyBytes"/>'tır. Küçük gövdeli isteğin kopmasını yanıt okuması gördüyse hata hedefindir.
    /// </summary>
    internal static bool HasLargeBody(HttpContext httpContext) =>
        HasBody(httpContext) && httpContext.Request.ContentLength is null or >= LargeBodyBytes;

    /// <summary>
    /// Gelen isteğin başlık listesinin yaklaşık boyutu (RFC 9113 §6.5.2): ham istek hedefinin baytları ile her başlık
    /// satırının adı, değeri ve 32 baytlık payı. Yalnız başlık sınırı hatasında çağrılır.
    /// </summary>
    internal static int RequestHeaderSize(HttpRequest request)
    {
        // RFC boyutu baytla tanımlar ve değerler UTF-8 iletilir; karakter sayısı ASCII dışı değeri küçük gösterirdi.
        var size = Encoding.UTF8.GetByteCount(
            request.HttpContext.Features.Get<IHttpRequestFeature>()?.RawTarget ?? string.Empty);
        foreach (var (name, values) in request.Headers)
        {
            foreach (var value in values)
            {
                size += name.Length + Encoding.UTF8.GetByteCount(value ?? string.Empty) + HeaderLineOverhead;
            }
        }

        return size;
    }

    private static bool IsSafe(HttpRequest request) =>
        RetryPolicy.IsSafeRequest(request.Method, request.Headers[RetryPolicy.IdempotencyKeyHeaderName]);

    /// <summary>
    /// Kabul edilen yanıtta çağrılır (GatewayHttpTransformer; deadline kapatıldıktan hemen sonra, yanıt başlıkları
    /// kopyalanmadan önce). <see cref="GatewayRequestContext.Lease"/> yarım açık test izniyse devre kararını durum koduna
    /// göre hemen verir: 500'ün altı devreyi kapatır, 500 ve üstü yeni bir uyku başlatır; <c>failure_statuses</c>
    /// yazılmışsa listede olmayan 5xx devreyi kapatır (3G-5). Geçişi loglar ve bağlamdaki kirayı aynı hedefin Normal
    /// izinli kirasıyla değiştirir. Pasif sayaç ve devre penceresi deneme sonunda işlenir. Diğer izinlerde hiçbir şey
    /// yapmaz ve ayırma yapmaz.
    /// </summary>
    internal void SettleProbe(GatewayRequestContext context, int status)
    {
        if (context.Lease.Permit != TargetPermit.HalfOpenProbe)
        {
            return;
        }

        // Sınır "Sonuç sınıflandırması" tablosunun 4. satırıyla aynıdır.
        var upstream = context.Route!.Upstream;
        var outcome = UpstreamAttempt.ToOutcome(
            status >= 500 ? UpstreamAttemptKind.ServerError : UpstreamAttemptKind.Success, status,
            upstream.CircuitFailureStatuses);
        var settled = context.Lease.SettleProbe(outcome, _timeProvider.GetUtcNow(), out var transition);
        context.Lease = settled;
        LogTransition(upstream, settled.Url, transition);
    }

    private void CompleteLease(UpstreamRuntime upstream, in TargetLease lease, TargetOutcome outcome) =>
        LogTransition(upstream, lease.Url, lease.Complete(outcome, _timeProvider.GetUtcNow()));

    private void LogTransition(UpstreamRuntime upstream, string url, TargetTransition transition)
    {
        if (transition == TargetTransition.None)
        {
            return;
        }

        // Tavanda kalan açılma istemci kaynaklı hata selinde sık olabilir: sayaç her seferinde artar, Warning upstream
        // başına dakikada en çok bir kez yazılır (3G-5). Adres yalnız log yazılacaksa ayrıştırılır.
        if ((transition & TargetTransition.CircuitOpenCapped) != 0)
        {
            _metrics?.CircuitOpenCapped(upstream.ProxyId);
            if (upstream.ProxyState.TryEnterCircuitCappedWarning(_timeProvider.GetUtcNow()))
            {
                LogCircuitOpenCapped(_logger, new Uri(url).Authority, upstream.ProxyId, upstream.Gate.Ceiling);
            }

            transition &= ~TargetTransition.CircuitOpenCapped;
            if (transition == TargetTransition.None)
            {
                return;
            }
        }

        // Geçişler seyrektir; adres yalnız burada ayrıştırılır. Yol ve sorgu loga yazılmaz (MR-11).
        var target = new Uri(url).Authority;
        if ((transition & TargetTransition.Ejected) != 0 && upstream.Policy.Passive is { } passive)
        {
            LogTargetEjected(_logger, target, upstream.ProxyId, (long)passive.Reactivation.TotalSeconds,
                passive.FailureThreshold);
        }

        if ((transition & TargetTransition.CircuitOpened) != 0)
        {
            LogCircuitOpened(_logger, target, upstream.ProxyId);
        }

        if ((transition & TargetTransition.CircuitClosed) != 0)
        {
            LogCircuitClosed(_logger, target, upstream.ProxyId);
        }
    }

    [LoggerMessage(Level = LogLevel.Debug,
        Message = "Upstream attempt {Attempt} to {Target} failed ({Failure}); retrying; proxy {ProxyId}, correlation id "
            + "{CorrelationId}, trace id {TraceId}.")]
    private static partial void LogAttemptFailed(ILogger logger, int attempt, string target, string failure,
        string proxyId, string correlationId, string traceId);

    [LoggerMessage(Level = LogLevel.Warning,
        Message = "Upstream target {Target} of proxy {ProxyId} was ejected for {ReactivationSeconds} s after "
            + "{Failures} consecutive failures.")]
    private static partial void LogTargetEjected(ILogger logger, string target, string proxyId,
        long reactivationSeconds, int failures);

    [LoggerMessage(Level = LogLevel.Warning,
        Message = "Circuit breaker opened for upstream target {Target} of proxy {ProxyId}.")]
    private static partial void LogCircuitOpened(ILogger logger, string target, string proxyId);

    [LoggerMessage(Level = LogLevel.Information,
        Message = "Circuit breaker closed for upstream target {Target} of proxy {ProxyId}.")]
    private static partial void LogCircuitClosed(ILogger logger, string target, string proxyId);

    [LoggerMessage(Level = LogLevel.Warning,
        Message = "Circuit breaker for upstream target {Target} of proxy {ProxyId} was not opened: {Ceiling} primary "
            + "targets may be ejected or have an open circuit at the same time and the cap is reached.")]
    private static partial void LogCircuitOpenCapped(ILogger logger, string target, string proxyId, int ceiling);
}
