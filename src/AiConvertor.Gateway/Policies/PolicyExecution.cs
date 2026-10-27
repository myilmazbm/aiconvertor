using System.Net.Http.Headers;
using AiConvertor.Core.Errors;
using AiConvertor.Gateway.Forwarding;
using AiConvertor.Gateway.Snapshots;
using AiConvertor.Gateway.Tracing;
using AiConvertor.Spi.Policies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;

namespace AiConvertor.Gateway.Policies;

/// <summary>
/// Bir isteğin politika zinciri yürütmesi (FR-4.2, docs/politikalar.md "Hat sırası ve yürütme"). Kancadan çıkan
/// istisna ve SPI sözleşmesinin ihlali <see cref="PolicyExecutionException"/> olur; istemci iptali ya da kancaya verilen
/// belirtecin iptaliyle (deadline, etkinlik zaman aşımı) çıkan <see cref="OperationCanceledException"/> olduğu gibi
/// taşınır (M-7).
/// Gövde okuyan politikalar için istek gövdesini tamponlar (FR-2.10, docs/politikalar.md "Gövde erişimi"). Hata
/// aşamasının kuralları docs/politikalar.md "Hata aşaması"ndadır. İstek izleniyorsa
/// (<see cref="GatewayRequestContext.Trace"/>) çağrılan ve çağrısı atlanan her politikanın span'ini yazar
/// (docs/gozlemlenebilirlik.md "İzleme").
/// </summary>
internal sealed class PolicyExecution
{
    internal const string RequestStage = "request";
    internal const string BackendRequestStage = "backend-request";
    internal const string ResponseStage = "response";
    internal const string ErrorResponseStage = "error-response";
    internal const string ResponseStartedViolation = "response-started";
    internal const string RequestLineChangedViolation = "request-line-changed";
    internal const string StatusChangedViolation = "status-changed";
    internal const string NullOutcomeViolation = "null-outcome";
    internal const string ManagedHeaderChangedViolation = "managed-header-changed";

    // Kaynak Gateway iken hata aşamasında ret başlığı kuralına (GatewayErrorWriter.IsReservedHeader) ek olarak geri
    // yüklenen adlar: gateway'in 405 ve sınır aşımı yanıtlarına yazdığı değerler.
    private static readonly string[] ErrorStageReservedNames = ["Allow", "Retry-After"];

    private readonly GatewayRequestContext _request;
    private ReadOnlyMemory<byte> _requestBody;
    private bool _requestBodyBuffered;

    // Okuyucu yalnız zincirde gövde okuyan bir politika varsa verilir; yoksa gövde akışla geçer (FR-2.10).
    private PolicyExecution(PolicyChain chain, HttpContext httpContext, GatewayRequestContext context, string proxyId)
    {
        Chain = chain;
        _request = context;
        Context = new PolicyContext(httpContext, context.ClientIp, context.CorrelationId, proxyId,
            chain.ReadsRequestBody ? ReadRequestBody : null);
    }

    public PolicyChain Chain { get; }

    public PolicyContext Context { get; }

    /// <summary>
    /// Backend isteği, yanıt ya da hata aşamasında yakalanan hata. Backend isteği ve yanıt aşamaları YARP'ın içinde
    /// çalışır ve YARP istisnayı kendi iletim hatası olarak raporlayabilir; middleware hatayı buradan okur.
    /// </summary>
    public PolicyExecutionException? Failure { get; private set; }

    /// <summary>
    /// İstek aşamasını çalıştırır ve ilk reddi döndürür. Politikasız rotada hiçbir nesne kurmaz ve senkron
    /// <see cref="PolicyOutcome.Continue"/> döner; aksi halde yürütmeyi <see cref="GatewayRequestContext.Policies"/>'e
    /// atar. <paramref name="cancellationToken"/> kancalara verilir: isteğin deadline belirteci, deadline yoksa
    /// <see cref="HttpContext.RequestAborted"/>.
    /// </summary>
    public static ValueTask<PolicyOutcome> RunRequestAsync(HttpContext httpContext, GatewayRequestContext context,
        CompiledRoute route, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(route);
        if (route.Policies.IsEmpty)
        {
            return new ValueTask<PolicyOutcome>(PolicyOutcome.Continue);
        }

        var execution = new PolicyExecution(route.Policies, httpContext, context, route.ProxyId);
        context.Policies = execution;
        return execution.RunRequestCoreAsync(cancellationToken);
    }

    /// <summary>
    /// İstek aşaması çalışmamışsa (ör. rota sonrası yükseltme reddi) Gateway hata aşaması için yürütmeyi kurar ve
    /// <see cref="GatewayRequestContext.Policies"/>'e atar; varsa onu döndürür.
    /// </summary>
    public static PolicyExecution GetOrCreate(HttpContext httpContext, GatewayRequestContext context,
        CompiledRoute route)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(route);
        return context.Policies ??= new PolicyExecution(route.Policies, httpContext, context, route.ProxyId);
    }

    /// <summary>
    /// Gateway'in hata yanıtında hata aşaması çalışır mı: rota bulunmuş, zincirde hata kancasını geçersiz kılan bir
    /// politika var ve kod <c>ERR-500</c> değil. False ise hiçbir nesne kurulmaz; ret yolu pahalılaşmaz.
    /// </summary>
    internal static bool ShouldRunGatewayErrorStage(CompiledRoute? route, ErrorDefinition error)
    {
        ArgumentNullException.ThrowIfNull(error);
        return route is { Policies.HasErrorResponseHooks: true }
            && !string.Equals(error.Code, GatewayErrors.InternalError.Code, StringComparison.Ordinal);
    }

    /// <summary>
    /// Backend isteği kancalarını istek sırasıyla çağırır; kanca istek satırına erişemez. Yalnız kancayı geçersiz kılan
    /// politikalar çağrılır (<see cref="PolicyChain.BackendRequest"/>, 3M-3) ve her birinden sonra gateway'in yönettiği
    /// başlıklar denetlenir (<see cref="ManagedHeaderChangedViolation"/>). Kancasız zincirde senkron tamamlanır ve ayırma
    /// yapmaz.
    /// </summary>
    public async ValueTask RunBackendRequestAsync(HttpRequestHeaders headers, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(headers);
        var policies = Chain.BackendRequest;
        for (var i = 0; i < policies.Length; i++)
        {
            var policy = policies[i];
            var start = _request.Trace?.Timestamp() ?? 0;
            try
            {
                await policy.Policy.OnBackendRequestAsync(Context, headers, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (!IsCancellation(ex, cancellationToken))
            {
                throw Fail(policies, i, BackendRequestStage, FailureName(ex), start);
            }
            catch (OperationCanceledException) when (_request.Trace is not null)
            {
                TraceEnd(policies, i, BackendRequestStage, start, TraceOutcome.Failed, TraceSkipReason.RequestFailed);
                throw;
            }

            if (!GatewayHttpTransformer.HasManagedHeadersIntact(headers, _request))
            {
                throw Fail(policies, i, BackendRequestStage, ManagedHeaderChangedViolation, start);
            }

            TraceContinue(policies, i, BackendRequestStage, start);
        }
    }

    /// <summary>
    /// Yanıt kancalarını yanıt sırasıyla çağırır ve her kancadan sonra sözleşmeyi denetler. Zincirde yanıt kancasını
    /// geçersiz kılan politika yoksa aşama atlanır (<see cref="PolicyChain.HasResponseHooks"/>, 3M-3): varsayılan kanca
    /// yanıta dokunmaz.
    /// </summary>
    public ValueTask RunResponseAsync(CancellationToken cancellationToken) =>
        Chain.HasResponseHooks ? RunResponseCoreAsync(ResponseStage, cancellationToken) : ValueTask.CompletedTask;

    /// <summary>
    /// Proxy'nin hata işleme koşuluna (FR-2.9) uyan backend yanıtının hata aşaması. Zincirde hata kancasını geçersiz
    /// kılan politika yoksa <see cref="PolicyErrorResponse"/> kurulmaz ve her politikanın
    /// <see cref="IPolicy.OnResponseAsync"/>'i çağrılır (köprünün eşdeğeri); kurallar ve aşama adı aynıdır. İki kancayı da
    /// geçersiz kılan politika yoksa aşama atlanır.
    /// </summary>
    /// <param name="status">Backend'in durumu; 400–599.</param>
    public ValueTask RunBackendErrorResponseAsync(int status, CancellationToken cancellationToken) =>
        Chain.HasErrorResponseHooks
            ? RunErrorResponseAsync(new PolicyErrorResponse { Status = status, Source = PolicyErrorSource.Backend },
                cancellationToken)
            : Chain.HasResponseHooks
                ? RunResponseCoreAsync(ErrorResponseStage, cancellationToken)
                : ValueTask.CompletedTask;

    /// <summary>
    /// Hata aşaması: <see cref="IPolicy.OnErrorResponseAsync"/>'i yanıt sırasıyla çağırır ve her kancadan sonra sözleşmeyi
    /// denetler. Kaynak Gateway ise ayrılmış adlar aşamadan önce kaydedilir ve aşama bitince kayıtlı değerlerine döner;
    /// kaynak Backend ise kurallar yanıt aşamasınınkiyle aynıdır.
    /// </summary>
    public async ValueTask RunErrorResponseAsync(PolicyErrorResponse error, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(error);
        var response = Context.HttpContext.Response;
        var status = response.StatusCode;
        var reserved = error.Source == PolicyErrorSource.Gateway ? SaveReservedHeaders(response.Headers) : null;
        var policies = Chain.Response;
        for (var i = 0; i < policies.Length; i++)
        {
            var start = _request.Trace?.Timestamp() ?? 0;
            try
            {
                await policies[i].Policy.OnErrorResponseAsync(Context, error, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (!IsCancellation(ex, cancellationToken))
            {
                throw Fail(policies, i, ErrorResponseStage, FailureName(ex), start);
            }
            catch (OperationCanceledException) when (_request.Trace is not null)
            {
                TraceEnd(policies, i, ErrorResponseStage, start, TraceOutcome.Failed, TraceSkipReason.RequestFailed);
                throw;
            }

            ThrowIfResponseChanged(policies, i, ErrorResponseStage, status, start);
            TraceContinue(policies, i, ErrorResponseStage, start);
        }

        if (reserved is not null)
        {
            RestoreReservedHeaders(response.Headers, reserved);
        }
    }

    private async ValueTask RunResponseCoreAsync(string stage, CancellationToken cancellationToken)
    {
        var status = Context.HttpContext.Response.StatusCode;
        var policies = Chain.Response;
        for (var i = 0; i < policies.Length; i++)
        {
            var start = _request.Trace?.Timestamp() ?? 0;
            try
            {
                await policies[i].Policy.OnResponseAsync(Context, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (!IsCancellation(ex, cancellationToken))
            {
                throw Fail(policies, i, stage, FailureName(ex), start);
            }
            catch (OperationCanceledException) when (_request.Trace is not null)
            {
                TraceEnd(policies, i, stage, start, TraceOutcome.Failed, TraceSkipReason.RequestFailed);
                throw;
            }

            ThrowIfResponseChanged(policies, i, stage, status, start);
            TraceContinue(policies, i, stage, start);
        }
    }

    private void ThrowIfResponseChanged(CompiledPolicy[] policies, int index, string stage, int status, long start)
    {
        var response = Context.HttpContext.Response;
        if (response.HasStarted || response.StatusCode != status)
        {
            throw Fail(policies, index, stage, response.HasStarted ? ResponseStartedViolation : StatusChangedViolation,
                start);
        }
    }

    private async ValueTask<PolicyOutcome> RunRequestCoreAsync(CancellationToken cancellationToken)
    {
        var httpContext = Context.HttpContext;
        var request = httpContext.Request;
        var (method, path, query) = (request.Method, request.Path.Value, request.QueryString.Value);
        var policies = Chain.Request;
        for (var i = 0; i < policies.Length; i++)
        {
            var policy = policies[i];

            // Gövde, okuyan ilk politikadan hemen önce bir kez okunur ve sonrakilerle paylaşılır. Önceki politikalar
            // (ör. kimlik doğrulama) reddederse hiç okunmaz.
            if (policy.ReadsRequestBody && !_requestBodyBuffered)
            {
                RequestBodyResult body;
                try
                {
                    body = await RequestBodyBuffer.ReadAsync(httpContext, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception) when (_request.Trace is not null)
                {
                    // Okuma iptal edildi ya da kesildi: istek hatayla biter ve okuyan politika çağrılmaz.
                    TraceEnd(policies, i, RequestStage, _request.Trace.Timestamp(), TraceOutcome.Skipped,
                        TraceSkipReason.RequestFailed);
                    throw;
                }

                if (body.Error is { } error)
                {
                    // Gövde hatası gateway'in reddidir: okuyan politika da çağrılmaz.
                    TraceEnd(policies, i, RequestStage, _request.Trace?.Timestamp() ?? 0, TraceOutcome.Skipped,
                        TraceSkipReason.RejectedEarlier);
                    return PolicyOutcome.Reject(error);
                }

                (_requestBody, _requestBodyBuffered) = (body.Body, true);
            }

            var start = _request.Trace?.Timestamp() ?? 0;
            PolicyOutcome outcome;
            try
            {
                outcome = await policy.Policy.OnRequestAsync(Context, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (!IsCancellation(ex, cancellationToken))
            {
                throw FailRequest(policies, i, FailureName(ex), start);
            }
            catch (OperationCanceledException) when (_request.Trace is not null)
            {
                TraceEnd(policies, i, RequestStage, start, TraceOutcome.Failed, TraceSkipReason.RequestFailed);
                throw;
            }

            // Yönlendirme rota eşleşmesinde yakalanan yolla yapılır; değişen istek satırı onunla ayrışırdı.
            var lineChanged = !string.Equals(request.Method, method, StringComparison.Ordinal)
                || !string.Equals(request.Path.Value, path, StringComparison.Ordinal)
                || !string.Equals(request.QueryString.Value, query, StringComparison.Ordinal);
            if (httpContext.Response.HasStarted || lineChanged)
            {
                throw FailRequest(policies, i,
                    httpContext.Response.HasStarted ? ResponseStartedViolation : RequestLineChangedViolation, start);
            }

            // M-4: null sonuç (ör. default(ValueTask<PolicyOutcome>)) iç hata değil, politikanın sözleşme ihlalidir.
            if (outcome is null)
            {
                throw FailRequest(policies, i, NullOutcomeViolation, start);
            }

            if (outcome.IsRejected)
            {
                TraceEnd(policies, i, RequestStage, start, TraceOutcome.Rejected, TraceSkipReason.RejectedEarlier);
                return outcome;
            }

            TraceContinue(policies, i, RequestStage, start);
        }

        return PolicyOutcome.Continue;
    }

    // Tampondan önce çağrılan okuyucu (ör. gövde bildirmemiş, zincirde önde duran bir politika) programlama hatasıdır.
    private ValueTask<ReadOnlyMemory<byte>> ReadRequestBody(CancellationToken cancellationToken) =>
        _requestBodyBuffered
            ? new ValueTask<ReadOnlyMemory<byte>>(_requestBody)
            : throw new InvalidOperationException(
                "The request body is buffered only before the first policy that declares body access.");

    // İstemci gittiyse ya da kancanın belirteci (deadline, YARP'ın etkinlik zaman aşımı) iptal edildiyse politika
    // suçlanmaz (M-7): middleware ve UpstreamForwarder bunu istemci iptali ya da 504 olarak işler. Belirteci iptal
    // edilmemişken çıkan OCE ise politikanın kendi hatasıdır.
    private bool IsCancellation(Exception exception, CancellationToken cancellationToken) =>
        exception is OperationCanceledException
        && (Context.HttpContext.RequestAborted.IsCancellationRequested || cancellationToken.IsCancellationRequested);

    // Backend isteği, yanıt ve hata aşamalarının hatası Failure'a yazılır (YARP istisnayı kendi hatası sayabilir); istek
    // aşamasınınki middleware'e doğrudan ulaşır.
    private PolicyExecutionException Fail(CompiledPolicy[] policies, int index, string stage, string failure,
        long start)
    {
        TraceEnd(policies, index, stage, start, TraceOutcome.Failed, TraceSkipReason.RequestFailed);
        return Failure = new PolicyExecutionException(policies[index], stage, failure);
    }

    private PolicyExecutionException FailRequest(CompiledPolicy[] policies, int index, string failure, long start)
    {
        TraceEnd(policies, index, RequestStage, start, TraceOutcome.Failed, TraceSkipReason.RequestFailed);
        return new PolicyExecutionException(policies[index], RequestStage, failure);
    }

    // --- İz (K-036 (e); docs/gozlemlenebilirlik.md "İzleme"). İz yoksa hiçbir şey yapılmaz ve ayırma olmaz. ---

    private void TraceContinue(CompiledPolicy[] policies, int index, string stage, long start)
    {
        if (_request.Trace is { } trace)
        {
            var policy = policies[index];
            trace.Add(KindOf(stage), policy.Id, policy.Type, start, trace.Timestamp(), TraceOutcome.Continue,
                attempt: AttemptOf(stage));
        }
    }

    /// <summary>
    /// Aşama <paramref name="index"/>'teki politikada bitti: politika <paramref name="outcome"/> ile yazılır
    /// (<c>skipped</c> ise çağrılmamıştır), aşamanın kalan politikaları <paramref name="reason"/> ile atlanır. Biten aşama
    /// istek ya da backend isteği aşamasıysa yanıt aşaması artık çalışmaz: yanıt kancalı zincirde her yanıt politikası
    /// da aynı nedenle atlanır. Backend isteği politikalarının span'i deneme numarasını taşır.
    /// </summary>
    private void TraceEnd(CompiledPolicy[] policies, int index, string stage, long start, TraceOutcome outcome,
        TraceSkipReason reason)
    {
        if (_request.Trace is not { } trace)
        {
            return;
        }

        var (kind, attempt, now) = (KindOf(stage), AttemptOf(stage), trace.Timestamp());
        var policy = policies[index];
        trace.Add(kind, policy.Id, policy.Type, start, now, outcome,
            outcome == TraceOutcome.Skipped ? reason : TraceSkipReason.None, attempt);
        Skip(trace, kind, policies, index + 1, reason, now, attempt);
        if ((kind is TraceSpanKind.RequestPolicy or TraceSpanKind.BackendRequestPolicy) && Chain.HasResponseHooks)
        {
            Skip(trace, TraceSpanKind.ResponsePolicy, Chain.Response, 0, reason, now, 0);
        }
    }

    private static void Skip(RequestTrace trace, TraceSpanKind kind, CompiledPolicy[] policies, int from,
        TraceSkipReason reason, long now, int attempt)
    {
        for (var i = from; i < policies.Length; i++)
        {
            trace.Add(kind, policies[i].Id, policies[i].Type, now, now, TraceOutcome.Skipped, reason, attempt);
        }
    }

    private int AttemptOf(string stage) =>
        string.Equals(stage, BackendRequestStage, StringComparison.Ordinal) ? _request.AttemptNumber : 0;

    // Hata yolunda "error-response" adıyla çalışan yanıt kancaları (köprü) da hata aşamasının span'ini alır.
    private static TraceSpanKind KindOf(string stage) =>
        string.Equals(stage, RequestStage, StringComparison.Ordinal) ? TraceSpanKind.RequestPolicy
        : string.Equals(stage, BackendRequestStage, StringComparison.Ordinal) ? TraceSpanKind.BackendRequestPolicy
        : string.Equals(stage, ResponseStage, StringComparison.Ordinal) ? TraceSpanKind.ResponsePolicy
        : TraceSpanKind.ErrorPolicy;

    private static string FailureName(Exception exception) =>
        exception.GetType().FullName ?? exception.GetType().Name;

    private static bool IsErrorStageReserved(string name)
    {
        if (GatewayErrorWriter.IsReservedHeader(name))
        {
            return true;
        }

        foreach (var reserved in ErrorStageReservedNames)
        {
            if (string.Equals(name, reserved, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static List<KeyValuePair<string, StringValues>> SaveReservedHeaders(IHeaderDictionary headers)
    {
        var saved = new List<KeyValuePair<string, StringValues>>();
        foreach (var header in headers)
        {
            if (IsErrorStageReserved(header.Key))
            {
                saved.Add(header);
            }
        }

        return saved;
    }

    // Kancanın eklediği ayrılmış adlar silinir; değiştirdiği ya da sildiği adlar kayıtlı değerle yeniden yazılır.
    private static void RestoreReservedHeaders(IHeaderDictionary headers,
        List<KeyValuePair<string, StringValues>> saved)
    {
        List<string>? added = null;
        foreach (var header in headers)
        {
            if (IsErrorStageReserved(header.Key) && !IsSaved(saved, header.Key))
            {
                (added ??= []).Add(header.Key);
            }
        }

        foreach (var name in added ?? [])
        {
            headers.Remove(name);
        }

        foreach (var (name, value) in saved)
        {
            headers[name] = value;
        }
    }

    private static bool IsSaved(List<KeyValuePair<string, StringValues>> saved, string name)
    {
        foreach (var header in saved)
        {
            if (string.Equals(header.Key, name, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}

/// <summary>
/// Bir politika kancasının istisnası ya da SPI sözleşmesinin ihlali; istek 500 ERR-500 ile sonlanır. Mesaj sabittir ve
/// iç istisna taşınmaz: içteki istisnanın mesajı ve zinciri çözülmüş config'ten secret taşıyabilir (MR-11).
/// </summary>
internal sealed class PolicyExecutionException(CompiledPolicy policy, string stage, string failure)
    : Exception("A policy failed.")
{
    public string PolicyId { get; } = policy.Id;

    public string PolicyType { get; } = policy.Type;

    /// <summary><c>request</c>, <c>backend-request</c>, <c>response</c> ya da <c>error-response</c>.</summary>
    public string Stage { get; } = stage;

    /// <summary>İstisna tipinin tam adı ya da ihlal adı (ör. <c>request-line-changed</c>, <c>null-outcome</c>).</summary>
    public string Failure { get; } = failure;
}
