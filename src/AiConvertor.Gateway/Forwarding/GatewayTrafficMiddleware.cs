using System.Diagnostics.CodeAnalysis;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Errors;
using AiConvertor.Core.Http;
using AiConvertor.Core.Outbound;
using AiConvertor.Gateway.Logging;
using AiConvertor.Gateway.Policies;
using AiConvertor.Gateway.Routing;
using AiConvertor.Gateway.Snapshots;
using AiConvertor.Gateway.Tracing;
using AiConvertor.Gateway.Upstreams;
using AiConvertor.Spi.Policies;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging;
using Microsoft.Net.Http.Headers;
using Yarp.ReverseProxy.Forwarder;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// Trafik dinleyicisinin tek işleyicisi: snapshot → bağlam → rota kararı (kodlanmış yol denetimi, ayrılmış önek
/// (K-028 (e)), eşleşme ve ham yol denetimleri (K-042 (k), (l)); <see cref="TryMatchRoute"/>) → yükseltme denetimi →
/// başlık değeri denetimi → deadline → politikaların istek aşaması → sorgu kipi (K-042 (n)) → bulkhead → gövdenin ham
/// okunması (yalnız yönlendirmede gövdeyi koruyan rotada, politika okumadıysa; K-041 (j)) →
/// <see cref="UpstreamForwarder"/>'ın deneme döngüsü (hedef seçimi, bağlantı kapısı, iletim, sınıflandırma, hedef
/// durumu, yeniden deneme ve failover) → hata eşlemesi (FR-1.1, FR-2.2, FR-2.4–2.7, FR-4.2, FR-20.8). İstek yolunda
/// merkezi erişim yoktur (MR-2); gövdeler akış halinde iletilir (FR-2.10); baskı altında küçük yanıt gövdesi ön okunur
/// (<see cref="ResponseReadAhead"/>). Tüm hata yanıtları katalogdaki kodla, isteğin korelasyon kimliğiyle ve snapshot
/// etkinken hata şablonlarıyla (FR-4.6) döner; rota bulunduktan sonraki hata yanıtlarında gövdeden önce politikaların
/// hata aşaması çalışır (FR-4.2 Hata Hattı). İstemci kaynaklı hatalar upstream'e yüklenmez. Trafik logu kuyruğu açıksa
/// her istek yanıt bittikten sonra kuyruğa tek kayıt yazar (FR-4.2 "Loglama: her zaman en son ve asenkron", K-036 (a)).
/// İzleme açıksa ve rota süzgece uyuyorsa isteğin izi kaydıyla taşınır (K-036 (e)).
/// </summary>
internal sealed partial class GatewayTrafficMiddleware
{
    private const int NotReadyRetryAfterSeconds = 1;

    // traceparent: "00-" + 32 hex trace-id + ...
    private const int TraceIdStart = 3;
    private const int TraceIdLength = 32;

    private readonly SnapshotHolder _holder;
    private readonly UpstreamForwarder _forwarder;
    private readonly TimeProvider _timeProvider;
    private readonly GatewayMetrics _metrics;
    private readonly TrafficLogQueue _log;
    private readonly TracingState _tracing;
    private readonly ILogger<GatewayTrafficMiddleware> _logger;

    public GatewayTrafficMiddleware(SnapshotHolder holder, UpstreamForwarder forwarder, TimeProvider timeProvider,
        GatewayMetrics metrics, TrafficLogQueue log, TracingState tracing, ILogger<GatewayTrafficMiddleware> logger)
    {
        ArgumentNullException.ThrowIfNull(holder);
        ArgumentNullException.ThrowIfNull(forwarder);
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentNullException.ThrowIfNull(metrics);
        ArgumentNullException.ThrowIfNull(log);
        ArgumentNullException.ThrowIfNull(tracing);
        ArgumentNullException.ThrowIfNull(logger);
        _holder = holder;
        _forwarder = forwarder;
        _timeProvider = timeProvider;
        _metrics = metrics;
        _log = log;
        _tracing = tracing;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext httpContext)
    {
        ArgumentNullException.ThrowIfNull(httpContext);

        // Kapalı kuyrukta (Agent'sız bağımsız gateway) saat okunmaz ve kayıt kurulmaz (K-036 (a)).
        var logged = _log.IsOpen;
        var at = logged ? _timeProvider.GetUtcNow() : default;
        var started = logged ? _timeProvider.GetTimestamp() : 0;

        // Snapshot bir kez okunur ve istek bu referansla tamamlanır; takas uçuştaki isteği etkilemez (MR-14).
        var snapshot = _holder.Current;

        // Bağlam rota eşleşmesinden önce kurulur: 404/405/503 yanıtları da aynı korelasyon kimliğini taşır.
        var context = GatewayRequestContext.Create(httpContext, snapshot?.Forwarding ?? ForwardingSettings.Empty);

        // Yönlendirme, şablon değerleri ve kayıt bu yolla ve metotla yapılır; politika Request.Path'i ya da metodu
        // değiştirse de etkilenmez.
        var method = httpContext.Request.Method;
        var path = httpContext.Request.Path.Value ?? "/";
        if (snapshot is null)
        {
            try
            {
                // Şablonlar snapshot'tadır; hazır olmayan gateway'in yanıtı şablonsuzdur.
                await GatewayErrorWriter.WriteAsync(httpContext, GatewayErrors.NotReady, context.CorrelationId,
                    retryAfterSeconds: NotReadyRetryAfterSeconds).ConfigureAwait(false);
            }
            finally
            {
                if (logged)
                {
                    WriteLog(httpContext, context, revision: 0, method, path, at, started);
                }
            }

            return;
        }

        var scope = new ErrorScope(httpContext, context, snapshot, null, path);
        RequestDeadline? deadline = null;
        try
        {
            // Ret istemci sonucudur ve loglanmaz. Rotasızdır: ham yol rotasına uyan istekte de sistem geneli şablon
            // kullanılır ve politika kancası çalışmaz (K-042 (k)).
            if (!TryMatchRoute(httpContext, context, snapshot, path, out var route, out var refusal, out var allow))
            {
                await WriteErrorAsync(scope, refusal, allow).ConfigureAwait(false);
                return;
            }

            scope = scope with { Route = route };
            context.Route = route;

            // Politikalardan önce yazılır: gövdeyi okuyan politikanın tamponu da ham gövdeyi saklar (K-041 (j)).
            context.KeepsRawBody = route.Upstream.ClientKey.Options.PreserveRedirectMethod;

            // İz log kaydıyla taşınır; kuyruk kapalıysa istek izlenmez (K-036 (e)). İzleme kapalıyken iş tek okuma ve
            // karşılaştırmadır.
            if (logged)
            {
                context.Trace = _tracing.TryStart(route.ProxyId);
            }

            // Rota kararından sonra, yük dengelemeden önce: gateway tünel kurmaz (MR-4, MR-12). Desteklenmeyen
            // yükseltme backend'e gitmeden reddedilir; h2c yok sayılır ve istek sıradan istek olarak iletilir.
            switch (UpgradeRequests.Classify(httpContext))
            {
                case UpgradeRequestKind.Unsupported:
                    await WriteErrorAsync(scope, GatewayErrors.BadRequest).ConfigureAwait(false);
                    return;
                case UpgradeRequestKind.H2c:
                    UpgradeRequests.Disable(httpContext);
                    break;
            }

            // Kestrel denetim karakterini ve HTTP/2'de baştaki ve sondaki boşluğu kabul eder. Katı hedef böyle isteğin
            // akışını ya da bağlantısını kapatır ve sağlıklıyken suçlanırdı. Değer kırpılmaz, boş satır da atılmaz:
            // iletilen bayt istemcininkinden farklı olurdu (K-018).
            if (HasMalformedHeaderValue(httpContext.Request.Headers))
            {
                await WriteErrorAsync(scope, GatewayErrors.BadRequest).ConfigureAwait(false);
                return;
            }

            // Deadline istek aşaması politikalarını, tüm denemeleri ve gecikmeleri kapsar; kancalar ona bağlı belirteç
            // alır. Zamanlayıcı gerektirmeyen rotada kurulmaz ve belirteç istemci iptalidir.
            deadline = RequestDeadline.Start(route, _timeProvider, httpContext.RequestAborted);
            context.Deadline = deadline;
            var cancellationToken = deadline?.Token ?? httpContext.RequestAborted;

            // Ret istemci sonucudur (404/405 gibi) ve loglanmaz; dengeleyici ilerlemez, backend çağrılmaz.
            var policyOutcome = await PolicyExecution
                .RunRequestAsync(httpContext, context, route, cancellationToken)
                .ConfigureAwait(false);
            if (policyOutcome.Error is { } rejection)
            {
                await WriteErrorAsync(scope, rejection, headers: policyOutcome.Headers).ConfigureAwait(false);
                return;
            }

            if (deadline is { IsExpired: true })
            {
                await HandleDeadlineExceededAsync(scope).ConfigureAwait(false);
                return;
            }

            // Politikalardan sonra ve denemelerden önce bir kez (K-042 (n)): politika istemcinin sorgusunu görür, bütün
            // denemeler aynı baytları gönderir.
            if (route.QueryEncoding is { } mode)
            {
                if (!QueryEncoding.TryEncode(mode, httpContext.Request.QueryString.Value ?? "", out var encodedQuery))
                {
                    await WriteErrorAsync(scope, GatewayErrors.BadRequest).ConfigureAwait(false);
                    return;
                }

                context.EncodedQuery = encodedQuery;
            }

            // Yuva alınmadan önce (3G-6): TryEnter ile yuvayı bırakan try/finally arasında istisna doğurabilecek satır
            // kalmaz; aksi halde yuva sızardı.
            context.UpstreamPath = route.GetUpstreamPath(path);

            // Bulkhead beklemez: sınır doluysa backend çağrılmadan 503 döner. Ret loglanmaz, metrikle izlenir.
            var upstream = route.Upstream;
            if (!upstream.ProxyState.TryEnter(upstream.MaxConcurrentRequests))
            {
                _metrics.BulkheadRejected(route.ProxyId);
                await WriteErrorAsync(scope, GatewayErrors.UpstreamConcurrencyLimitExceeded).ConfigureAwait(false);
                return;
            }

            // Yuva bağlamla tutulur: açık kipte yanıt ön okuması (ResponseReadAhead) onu gövde upstream'den okununca
            // bırakabilir. Kapalı kipte (varsayılan) yuvayı yalnız aşağıdaki son blok bırakır.
            context.HoldUpstreamSlot(upstream.ProxyState);
            ErrorDefinition? bodyError = null;
            ForwardResult result = default;
            try
            {
                // Yuvadan sonra okunur: aynı anda tutulan ham gövde sayısı bulkhead ile sınırlı kalır. Hedef seçiminden
                // öncedir: gövdesini yavaş gönderen istemci dengeleyiciyi ilerletmez ve hedefin iznini tutmaz.
                if (context is { KeepsRawBody: true, RawBody: null })
                {
                    bodyError = await RequestBodyBuffer.ReadRawAsync(httpContext, context, cancellationToken)
                        .ConfigureAwait(false);
                }

                // Sayaç iletim (akışlı istek gövdesi ve yanıt gövdesi dahil) bitene kadar tutulur; açık kipte ön okumalı
                // yanıtta upstream gövdesi okununca bırakılır. Bırakma idempotenttir.
                if (bodyError is null)
                {
                    result = await _forwarder.ForwardAsync(httpContext, context, route, cancellationToken)
                        .ConfigureAwait(false);
                }
            }
            finally
            {
                context.ReleaseUpstreamSlot();
                if (context.RetryBudgetExhausted)
                {
                    _metrics.RetryBudgetExhausted(route.ProxyId);
                    LogRetryBudgetExhausted(_logger, route.ProxyId, context.CorrelationId);
                }
            }

            if (bodyError is not null)
            {
                // Sınırı aşan ya da bozuk gövde istemci sonucudur ve loglanmaz (politikanın okuduğu gövde gibi).
                await WriteErrorAsync(scope, bodyError).ConfigureAwait(false);
                return;
            }

            if (result.NoTarget)
            {
                // Panik modu yoktur: hiçbir hedef istek alamıyorsa backend çağrılmadan fail-closed 503 döner.
                LogNoAvailableTarget(_logger, route.ProxyId, context.CorrelationId, TraceId(context));
                await WriteErrorAsync(scope, GatewayErrors.NoAvailableTarget).ConfigureAwait(false);
                return;
            }

            if (result.PoolWaitTimedOut)
            {
                // Bulkhead reddi gibi: loglanmaz, metrikle izlenir. Hedef suçlanmamıştır ve istek ona gönderilmemiştir.
                _metrics.PoolWaitTimeout(route.ProxyId);
                await WriteErrorAsync(scope, GatewayErrors.UpstreamConnectionWaitTimeout).ConfigureAwait(false);
                return;
            }

            // YARP transformer'daki politika hatasını kendi iletim hatası olarak raporlayabilir; eşleme yapılmaz.
            // Dolmuş deadline YARP'ın iptal ya da zaman aşımı bildiriminden önce gelir.
            if (context.Policies?.Failure is { } failure)
            {
                await HandlePolicyFailureAsync(scope, failure).ConfigureAwait(false);
            }
            else if (result.Kind == UpstreamAttemptKind.StreamIdleTimeout)
            {
                HandleStreamIdleTimeout(scope, result);
            }
            else if (deadline is { IsExpired: true })
            {
                await HandleDeadlineExceededAsync(scope).ConfigureAwait(false);
            }
            else if ((result.Error != ForwarderError.None || result.DiscardedWithoutTarget)
                // Hedefin istek gövdesini okumadan tam verdiği yanıt hata değildir; olduğu gibi istemciye bırakılır.
                && !UpstreamAttempt.IsAnsweredUpload(result.Error, context.AcceptedStatus, result.Exception))
            {
                await HandleForwarderErrorAsync(scope, result).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (httpContext.RequestAborted.IsCancellationRequested)
        {
            // İstemci gitti; yazılacak kimse yok.
            LogClientAborted(_logger, scope.Route?.ProxyId, context.CorrelationId, TraceId(context));
        }
        catch (OperationCanceledException) when (deadline is { IsExpired: true })
        {
            // Politika, gövde okuma, bağlantı kapısındaki bekleme ya da gecikme deadline belirteciyle kesildi (M-7); iç
            // hata değildir.
            await HandleDeadlineExceededAsync(scope).ConfigureAwait(false);
        }
        catch (PolicyExecutionException failure)
        {
            await HandlePolicyFailureAsync(scope, failure).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            LogUnexpectedError(_logger, GatewayErrors.InternalError.Code, scope.Route?.ProxyId,
                context.CorrelationId, TraceId(context), ex);
            await WriteOrAbortAsync(scope, GatewayErrors.InternalError).ConfigureAwait(false);
        }
        finally
        {
            deadline?.Dispose();
            if (logged)
            {
                WriteLog(httpContext, context, snapshot.Revision, method, path, at, started);
            }
        }
    }

    /// <summary>
    /// Rota kararının bütün adımları (K-042 (k), (l)). İşaretli istek kodlanmış ayırıcı ya da yol parametresi taşır
    /// (<see cref="EncodedPathSeparators"/>); yalnız ham yol rotasına uyarsa iletilir. Ham yol rotasına uyan her istek,
    /// işaretsiz olsa da, ham yol retlerinden, ayrılmış önek denetiminden ve kanonik yolla yapılan ikinci eşleşmeden geçer:
    /// backend'in kanonik okuyacağı yol başka bir rotanınsa o rotanın politikaları atlatılmış olurdu.
    /// </summary>
    private static bool TryMatchRoute(HttpContext httpContext, GatewayRequestContext context, CompiledSnapshot snapshot,
        string path, [NotNullWhen(true)] out CompiledRoute? route, [NotNullWhen(false)] out ErrorDefinition? refusal,
        out string? allow)
    {
        route = null;
        allow = null;

        // Rota eşleşmesinden önce (G-13, G-3): işaretli yol, tanımsız bir rota altında da 404 yerine 400 alır.
        var marked = EncodedPathSeparators.IsRejected(httpContext);
        if (marked && !snapshot.HasRawPathRoutes)
        {
            refusal = GatewayErrors.BadRequest;
            return false;
        }

        // Ayrılmış önek bütün rollerde rota tablosuna girmez (K-028 (e)): catch-all bir proxy Worker kimlik uçlarını
        // gölgeleyemez. Kimlik uçlarının işleyicisi verilmişse dinleyici katmanı bu yolları buraya göndermez; bu
        // kural işleyicisiz rollerde ve işleyicinin seçmediği yollarda tek savunmadır.
        if (!marked && ReservedPaths.IsReserved(path))
        {
            refusal = GatewayErrors.RouteNotFound;
            return false;
        }

        var match = Match(httpContext, context, snapshot, path);
        if (marked && match.Value is not { RawPath: true })
        {
            refusal = GatewayErrors.BadRequest;
            return false;
        }

        if (match.Value is not { } matched)
        {
            allow = match.Allow;
            refusal = match.Status == RouteMatchStatus.MethodNotAllowed
                ? GatewayErrors.MethodNotAllowed
                : GatewayErrors.RouteNotFound;
            return false;
        }

        if (matched.RawPath)
        {
            var rawTarget = httpContext.Features.Get<IHttpRequestFeature>()?.RawTarget;
            if (!RawRequestPath.TryGetUpstreamPath(rawTarget, matched.BasePath, out var rawPath, out var upstreamPath,
                    matched.EncodedBasePath)
                || !CanonicalRequestPath.TryCreate(rawPath, out var canonicalPath))
            {
                refusal = GatewayErrors.BadRequest;
                return false;
            }

            if (ReservedPaths.IsReserved(path) || ReservedPaths.IsReserved(canonicalPath))
            {
                refusal = GatewayErrors.RouteNotFound;
                return false;
            }

            // Aynı başvuru aynı endpoint ve aynı taban yolu demektir; 404 ve 405'te değer null'dır.
            if (!string.Equals(canonicalPath, path, StringComparison.Ordinal)
                && !ReferenceEquals(Match(httpContext, context, snapshot, canonicalPath).Value, matched))
            {
                refusal = GatewayErrors.BadRequest;
                return false;
            }

            context.RawUpstreamPath = upstreamPath;
        }

        route = matched;
        refusal = null;
        return true;
    }

    private static bool HasMalformedHeaderValue(IHeaderDictionary headers)
    {
        foreach (var (name, values) in headers)
        {
            foreach (var value in values)
            {
                if (!HttpGrammar.IsWellFormedFieldValue(value))
                {
                    return true;
                }
            }

            // HTTP istemcisi HTTP/2'de satırları tek alanda birleştirir ve ayırıcı boşlukla biter (", ", Cookie'de "; "):
            // boş son satır alanı boşlukla bitirir. User-Agent'ın ayırıcısı yalnız boşluktur; onda boş ilk satır da alanı
            // boşlukla başlatır.
            if (values.Count > 1
                && (string.IsNullOrEmpty(values[^1])
                    || (string.IsNullOrEmpty(values[0])
                        && string.Equals(name, HeaderNames.UserAgent, StringComparison.OrdinalIgnoreCase))))
            {
                return true;
            }
        }

        return false;
    }

    // Host, FR-4.7'nin host'udur: güvenilmeyen peer'in X-Forwarded-Host ve Forwarded başlıkları rotayı seçemez.
    private static RouteMatch<CompiledRoute> Match(HttpContext httpContext, GatewayRequestContext context,
        CompiledSnapshot snapshot, string path) =>
        snapshot.Routes.Match(httpContext.Request.Method, path, context.ForwardedHost, httpContext.Request.Headers);

    /// <summary>
    /// Ayrılmış yol işleyicisini (Worker kimlik uçları) trafik loguyla sarar (K-036 (a), SK-8 seçenek A). İşleyici hattın
    /// dışındadır: bağlam kurulmaz, yanıt ve istek değişmez. Kayıtta proxy ve hata kodu yoktur; korelasyon kimliği
    /// gelen ya da üretilen, trace-id üretilendir. Gövde, başlık ve <c>client_id</c> yazılmaz. İşleyicinin istisnası
    /// yukarı gider; kayıt sunucunun istemciye göndereceği kodu taşır. Kuyruk kapalıysa yalnız işleyici çağrılır.
    /// </summary>
    public Task InvokeReservedAsync(HttpContext httpContext, RequestDelegate handler)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        ArgumentNullException.ThrowIfNull(handler);
        return _log.IsOpen ? InvokeReservedLoggedAsync(httpContext, handler) : handler(httpContext);
    }

    private async Task InvokeReservedLoggedAsync(HttpContext httpContext, RequestDelegate handler)
    {
        var at = _timeProvider.GetUtcNow();
        var started = _timeProvider.GetTimestamp();
        var request = httpContext.Request;
        var method = request.Method;
        var path = request.Path.Value ?? "/";

        // İstemci adresi trafik hattının kuralıyla (FR-4.7) ve etkin snapshot'ın ayarlarıyla çözülür.
        var snapshot = _holder.Current;
        var clientIp = GatewayRequestContext.ResolveClientIp(httpContext,
            snapshot?.Forwarding ?? ForwardingSettings.Empty);
        var correlationId = CorrelationId.GetOrCreate(request.Headers[CorrelationId.HeaderName]);
        var (traceParent, _) = TraceContext.Create(default);
        int? failedStatus = null;
        try
        {
            await handler(httpContext).ConfigureAwait(false);
        }
        catch (Exception ex) when (!httpContext.Response.HasStarted
            && !httpContext.RequestAborted.IsCancellationRequested)
        {
            // İşleyicinin istisnasını yakalayan katman yoktur. Yanıt başlamadıysa Kestrel BadHttpRequestException'ın
            // kodunu (ör. yavaş gövdede 408, bozuk gövdede 400), öteki istisnalarda 500 gönderir; Response.StatusCode
            // ise hâlâ 200 olabilir. Kayıt istemciye giden kodu taşır (FR-4.2). İstemci gittiyse kod gitmez ve trafik
            // hattındaki gibi değişmez.
            failedStatus = ex is BadHttpRequestException badRequest
                ? badRequest.StatusCode
                : StatusCodes.Status500InternalServerError;
            throw;
        }
        finally
        {
            _log.TryWrite(new TrafficLogEntry(at, started, _timeProvider.GetTimestamp(),
                failedStatus ?? httpContext.Response.StatusCode, method, path, proxyId: null, snapshot?.Revision ?? 0,
                clientIp, correlationId, traceParent, errorCode: null, identity: null));
        }
    }

    // Kayıt yanıt bittikten sonra yazılır: süre gövde akışını kapsar, durum istemciye giden son koddur (FR-4.2). Yazım
    // beklemez ve istisna fırlatmaz; dolu kuyrukta kayıt düşer.
    private void WriteLog(HttpContext httpContext, GatewayRequestContext context, long revision, string method,
        string path, DateTimeOffset at, long started) =>
        _log.TryWrite(new TrafficLogEntry(at, started, _timeProvider.GetTimestamp(), httpContext.Response.StatusCode,
            method, path, context.Route?.ProxyId, revision, context.ClientIp, context.CorrelationId,
            context.TraceParent, context.ErrorCode, PolicyRequestIdentity.Get(httpContext), context.Trace));

    private Task HandleDeadlineExceededAsync(ErrorScope scope)
    {
        var context = scope.Context;
        var route = scope.Route!;
        LogDeadlineExceeded(_logger, (long)route.Deadline.TotalSeconds, context.AttemptNumber, route.ProxyId,
            context.CorrelationId, TraceId(context));
        return WriteOrAbortAsync(scope, GatewayErrors.UpstreamTimeout);
    }

    // Yanıt başlamıştır: istemci yarım akışı tamamlanmış sanmasın diye bağlantı kesilir.
    private void HandleStreamIdleTimeout(ErrorScope scope, in ForwardResult result)
    {
        var context = scope.Context;
        var route = scope.Route!;
        LogStreamIdleTimeout(_logger, (long)route.StreamIdleTimeout!.Value.TotalSeconds, route.ProxyId,
            new Uri(result.Destination!).Authority, context.CorrelationId, TraceId(context));
        scope.HttpContext.Abort();
    }

    private Task HandlePolicyFailureAsync(ErrorScope scope, PolicyExecutionException failure)
    {
        // İstisna nesnesi verilmez: sarmalayıcının mesajı sabittir, iç istisnanın yalnız tip adı taşınır (MR-11).
        LogPolicyFailure(_logger, failure.PolicyId, failure.PolicyType, failure.Stage, failure.Failure,
            scope.Route?.ProxyId, scope.Context.CorrelationId, TraceId(scope.Context));
        return WriteOrAbortAsync(scope, GatewayErrors.InternalError);
    }

    private Task HandleForwarderErrorAsync(ErrorScope scope, in ForwardResult result)
    {
        var httpContext = scope.HttpContext;
        var context = scope.Context;
        var (error, exception, proxyId) = (result.Error, result.Exception, scope.Route!.ProxyId);

        // İstemci iptali: yanıtı okuyacak kimse yok ve upstream suçlanmaz.
        if (error is ForwarderError.RequestCanceled or ForwarderError.RequestBodyCanceled
                or ForwarderError.ResponseBodyCanceled
            || httpContext.RequestAborted.IsCancellationRequested)
        {
            LogClientFailure(_logger, error, null, proxyId, context.CorrelationId, TraceId(context));
            return Task.CompletedTask;
        }

        ErrorDefinition? definition;
        switch (error)
        {
            case ForwarderError.RequestBodyClient:
                // Sınırı aşan ya da bozuk gövde istemcinin hatasıdır; BadHttpRequestException yoksa istemci kopmuştur.
                definition = UpstreamAttempt.FindException<BadHttpRequestException>(exception) is { } badRequest
                    ? badRequest.StatusCode == StatusCodes.Status413PayloadTooLarge
                        ? GatewayErrors.RequestBodyTooLarge
                        : GatewayErrors.BadRequest
                    : null;
                LogClientFailure(_logger, error, definition?.Code, proxyId, context.CorrelationId, TraceId(context));
                break;

            case ForwarderError.ResponseBodyClient:
                // Yanıt başlamıştır ve istemci okumayı bırakmıştır; yazılacak gövde yok.
                LogClientFailure(_logger, error, null, proxyId, context.CorrelationId, TraceId(context));
                return Task.CompletedTask;

            default:
                // Yeniden deneme için atılan yanıtın yerine yeni deneme yapılamadıysa (nadir yarış; hata None) istemci
                // 502 ERR-301 alır. Kancası kendi belirteciyle iptal olan deneme Timeout sınıfındadır (M-7).
                // TLS hatası yalnız istemci sertifikası sunan upstream'de ERR-304'tür (K-041 (g)).
                definition = error == ForwarderError.RequestTimedOut || result.Kind == UpstreamAttemptKind.Timeout
                    ? GatewayErrors.UpstreamTimeout
                    : UpstreamAttempt.FindException<OutboundBlockedException>(exception) is not null
                        ? GatewayErrors.OutboundBlocked
                        : scope.Route.Upstream.ClientKey.Options.ClientIdentity is not null
                            && UpstreamAttempt.IsTlsFailure(exception)
                            ? GatewayErrors.UpstreamMtlsFailed
                            : GatewayErrors.UpstreamUnavailable;

                // İstisna nesnesi verilmez: mesajı ve iç zinciri URL ya da başlık taşıyabilir (MR-11).
                LogUpstreamFailure(_logger, definition.Code, error, exception?.GetBaseException().GetType().FullName,
                    proxyId, new Uri(result.Destination!).Authority, context.CorrelationId, TraceId(context));
                break;
        }

        return definition is null ? Task.CompletedTask : WriteOrAbortAsync(scope, definition);
    }

    private Task WriteOrAbortAsync(ErrorScope scope, ErrorDefinition error)
    {
        if (scope.HttpContext.Response.HasStarted)
        {
            // Durum satırı gitmiştir; istemci yarım yanıtı tamamlanmış sanmasın diye bağlantı kesilir.
            scope.HttpContext.Abort();
            return Task.CompletedTask;
        }

        return WriteErrorAsync(scope, error);
    }

    /// <summary>
    /// Snapshot etkinken yazılan tüm hataların tek yolu: şablon seti rota varsa proxy'ninki, yoksa sistem genelidir.
    /// Başlıklar hazırlanır, gerekiyorsa hata aşaması çalışır, sonra gövde yazılır.
    /// </summary>
    private Task WriteErrorAsync(ErrorScope scope, ErrorDefinition error, string? allow = null,
        IReadOnlyList<KeyValuePair<string, string>>? headers = null)
    {
        var (httpContext, context, snapshot, route, _) = scope;
        var template = GatewayErrorWriter.Prepare(httpContext, error, context.CorrelationId,
            route?.ErrorTemplates ?? snapshot.ErrorTemplates, allow, headers: headers);
        return PolicyExecution.ShouldRunGatewayErrorStage(route, error)
            ? WriteAfterErrorStageAsync(scope, error, template)
            : WriteBodyAsync(scope, error, template);
    }

    // Aşamanın hatası burada işlenir: bu yol catch bloklarından da (deadline) çağrılır. Hata yanıtı ERR-500'dür ve
    // ERR-500'de aşama yeniden çalışmaz. Belirteç daima istemci iptalidir; deadline'la kesilmez.
    private async Task WriteAfterErrorStageAsync(ErrorScope scope, ErrorDefinition error,
        CompiledErrorTemplate? template)
    {
        var (httpContext, context, _, route, _) = scope;
        try
        {
            var stageError = new PolicyErrorResponse
            {
                Status = error.Status,
                Code = error.Code,
                Source = PolicyErrorSource.Gateway,
            };
            await PolicyExecution.GetOrCreate(httpContext, context, route!)
                .RunErrorResponseAsync(stageError, httpContext.RequestAborted).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (httpContext.RequestAborted.IsCancellationRequested)
        {
            LogClientAborted(_logger, route!.ProxyId, context.CorrelationId, TraceId(context));
            return;
        }
        catch (PolicyExecutionException failure)
        {
            await HandlePolicyFailureAsync(scope, failure).ConfigureAwait(false);
            return;
        }

        await WriteBodyAsync(scope, error, template).ConfigureAwait(false);
    }

    private Task WriteBodyAsync(ErrorScope scope, ErrorDefinition error, CompiledErrorTemplate? template)
    {
        var (httpContext, context, _, route, path) = scope;
        var values = new ErrorTemplateValues(context.CorrelationId, httpContext.Request.Method, path,
            route?.ProxyId ?? "", route?.ProxyName ?? "", _timeProvider.GetUtcNow());
        return GatewayErrorWriter.WriteBodyAsync(httpContext, error, context.CorrelationId, template, values);
    }

    internal static string TraceId(GatewayRequestContext context) => TraceId(context.TraceParent);

    /// <summary><c>traceparent</c> değerinin trace-id'si; değer null ya da kısaysa boş dize (istisna fırlatmaz).</summary>
    internal static string TraceId(string? traceParent) =>
        traceParent is { Length: >= TraceIdStart + TraceIdLength }
            ? traceParent.Substring(TraceIdStart, TraceIdLength)
            : string.Empty;

    [LoggerMessage(Level = LogLevel.Warning,
        Message = "Upstream request failed with {ErrorCode} ({ForwarderError}, {ExceptionType}); proxy {ProxyId}, "
            + "destination {Destination}, correlation id {CorrelationId}, trace id {TraceId}.")]
    private static partial void LogUpstreamFailure(ILogger logger, string errorCode, ForwarderError forwarderError,
        string? exceptionType, string proxyId, string destination, string correlationId, string traceId);

    [LoggerMessage(Level = LogLevel.Warning,
        Message = "Request deadline of {DeadlineSeconds} s exceeded after {Attempts} upstream attempts; proxy {ProxyId}, "
            + "correlation id {CorrelationId}, trace id {TraceId}.")]
    private static partial void LogDeadlineExceeded(ILogger logger, long deadlineSeconds, int attempts, string proxyId,
        string correlationId, string traceId);

    [LoggerMessage(Level = LogLevel.Warning,
        Message = "Upstream response stream exceeded the idle limit of {IdleSeconds} s; proxy {ProxyId}, destination "
            + "{Destination}, correlation id {CorrelationId}, trace id {TraceId}.")]
    private static partial void LogStreamIdleTimeout(ILogger logger, long idleSeconds, string proxyId,
        string destination, string correlationId, string traceId);

    [LoggerMessage(Level = LogLevel.Debug,
        Message = "Retry budget exhausted for proxy {ProxyId}; correlation id {CorrelationId}.")]
    private static partial void LogRetryBudgetExhausted(ILogger logger, string proxyId, string correlationId);

    [LoggerMessage(Level = LogLevel.Warning,
        Message = "No upstream target is available for proxy {ProxyId}; correlation id {CorrelationId}, trace id "
            + "{TraceId}.")]
    private static partial void LogNoAvailableTarget(ILogger logger, string proxyId, string correlationId,
        string traceId);

    [LoggerMessage(Level = LogLevel.Debug,
        Message = "Request ended on the client side ({ForwarderError}, response {ErrorCode}); proxy {ProxyId}, "
            + "correlation id {CorrelationId}, trace id {TraceId}.")]
    private static partial void LogClientFailure(ILogger logger, ForwarderError forwarderError, string? errorCode,
        string proxyId, string correlationId, string traceId);

    [LoggerMessage(Level = LogLevel.Debug,
        Message = "Request aborted by the client; proxy {ProxyId}, correlation id {CorrelationId}, trace id {TraceId}.")]
    private static partial void LogClientAborted(ILogger logger, string? proxyId, string correlationId,
        string traceId);

    [LoggerMessage(Level = LogLevel.Error,
        Message = "Policy {PolicyId} ({PolicyType}) failed in the {Stage} stage: {Failure}; proxy {ProxyId}, "
            + "correlation id {CorrelationId}, trace id {TraceId}.")]
    private static partial void LogPolicyFailure(ILogger logger, string policyId, string policyType, string stage,
        string failure, string? proxyId, string correlationId, string traceId);

    [LoggerMessage(Level = LogLevel.Error,
        Message = "Unexpected error in the traffic pipeline ({ErrorCode}); proxy {ProxyId}, correlation id "
            + "{CorrelationId}, trace id {TraceId}.")]
    private static partial void LogUnexpectedError(ILogger logger, string errorCode, string? proxyId,
        string correlationId, string traceId, Exception exception);

    // Hata yanıtının şablon seti ve değerleri için gereken istek durumu; değer tipidir, istek başına ayırma yapmaz.
    private readonly record struct ErrorScope(HttpContext HttpContext, GatewayRequestContext Context,
        CompiledSnapshot Snapshot, CompiledRoute? Route, string Path);
}
