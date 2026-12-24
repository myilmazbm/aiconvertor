using System.Net.Http.Headers;
using Microsoft.AspNetCore.Http;
using Microsoft.Net.Http.Headers;
using Yarp.ReverseProxy.Forwarder;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// Backend isteğini ve istemci yanıtını gateway kurallarıyla biçimler. YARP'ın temel <see cref="HttpTransformer"/>'ı
/// tüm başlıkları kopyalar (gelen Host, traceparent, X-Correlation-ID ve sahte X-Forwarded-* dahil); bu sınıf onları
/// <see cref="GatewayRequestContext"/> değerleriyle tek değerli olarak yeniden yazar ve hop-by-hop başlıkları iki
/// yönde de temizler (FR-2.7, FR-4.7, MR-11). Politika zincirinin backend isteği ve yanıt aşamaları bu kurallardan
/// sonra çalışır; istemcinin ya da backend'in <c>Connection</c> başlığı politikanın başlığını sildiremez. Yeniden
/// denenecek durum kodlu backend yanıtını istemciye kopyalamadan atar (FR-2.6); kabul ettiği yanıtta isteğin deadline'ını
/// kapatır ve yarım açık test isteğinin kararını verir. Proxy'nin hata işleme koşuluna (FR-2.9) uyan yanıtta yanıt
/// aşaması yerine hata aşaması çalışır. Yanıt ön okuması açıksa (bütçeli dönüştürücü) kopyalanacak yanıtta koşullar
/// tutarsa gövde ön okunur (<see cref="ResponseReadAhead"/>). Durumsuzdur; tek örnek tüm isteklerde paylaşılır.
/// </summary>
internal sealed class GatewayHttpTransformer : HttpTransformer
{
    // Expect de silinir: 100-continue'yu istemci tarafında Kestrel, backend tarafında HttpClient yönetir.
    private static readonly string[] RequestHopByHop =
        ["Connection", "Keep-Alive", "Proxy-Connection", "TE", "Trailer", "Transfer-Encoding", "Upgrade", "Expect"];

    private static readonly string[] ResponseHopByHop =
        ["Connection", "Keep-Alive", "Proxy-Connection", "TE", "Trailer", "Transfer-Encoding", "Upgrade"];

    private readonly TimeProvider _timeProvider;
    private readonly ReadAheadBudget? _readAheadBudget;
    private readonly GatewayMetrics? _metrics;

    /// <summary>Hedef durumlarını sistem saatiyle okur; trafik hattı DI'daki <see cref="TimeProvider"/>'ı verir.</summary>
    public GatewayHttpTransformer()
        : this(TimeProvider.System)
    {
    }

    /// <summary>Yanıt ön okuması yapmaz (bütçesiz; yalnız testler).</summary>
    public GatewayHttpTransformer(TimeProvider timeProvider)
        : this(timeProvider, null)
    {
    }

    /// <param name="timeProvider">Hedef durumlarının saati.</param>
    /// <param name="readAheadBudget">
    /// Yanıt ön okumasının bütçesi (<see cref="ResponseReadAhead"/>). Trafik hattı DI'daki tekili yalnız
    /// <c>Gateway:ResponseReadAhead:Enabled</c> <c>true</c> iken (açık kip) verir; null ise ön okuma yapılmaz.
    /// </param>
    public GatewayHttpTransformer(TimeProvider timeProvider, ReadAheadBudget? readAheadBudget)
        : this(timeProvider, readAheadBudget, null)
    {
    }

    /// <param name="timeProvider">Hedef durumlarının saati.</param>
    /// <param name="readAheadBudget">Yanıt ön okumasının bütçesi; null ise ön okuma yapılmaz.</param>
    /// <param name="metrics">
    /// Ön okumanın sayacı (<see cref="GatewayMetrics.ReadAhead"/>); trafik hattı DI'daki tekili verir. Null ise ön okunan
    /// yanıt sayılmaz.
    /// </param>
    public GatewayHttpTransformer(TimeProvider timeProvider, ReadAheadBudget? readAheadBudget, GatewayMetrics? metrics)
    {
        ArgumentNullException.ThrowIfNull(timeProvider);
        _timeProvider = timeProvider;
        _readAheadBudget = readAheadBudget;
        _metrics = metrics;
    }

    /// <summary>
    /// Dönüştürücü bütçelidir, yani yanıt ön okuması açıktır. Deneme döngüsü buna göre istek gövdesinin sonunu izler
    /// (<see cref="ReplayGuardStream.Ended"/>; 9cG-2).
    /// </summary>
    internal bool ReadsAhead => _readAheadBudget is not null;

    public override async ValueTask TransformRequestAsync(HttpContext httpContext, HttpRequestMessage proxyRequest,
        string destinationPrefix, CancellationToken cancellationToken)
    {
        var context = GetContext(httpContext);
        await base.TransformRequestAsync(httpContext, proxyRequest, destinationPrefix, cancellationToken)
            .ConfigureAwait(false);

        var incoming = httpContext.Request.Headers;
        proxyRequest.RequestUri = RequestUtilities.MakeDestinationAddress(
            destinationPrefix, new PathString(context.UpstreamPath), httpContext.Request.QueryString);
        proxyRequest.Headers.Host = null;

        RemoveForwardingHeaders(proxyRequest.Headers);
        if (proxyRequest.Content is { } content)
        {
            RemoveForwardingHeaders(content.Headers);
        }

        foreach (var name in RequestHopByHop)
        {
            RemoveHeader(proxyRequest, name);
        }

        foreach (var connection in incoming.Connection)
        {
            RemoveConnectionOptions(connection, RequestHopByHop, proxyRequest,
                static (request, name) => RemoveHeader(request, name));
        }

        // Transfer-Encoding varken Content-Length geçersizdir (RFC 9112 §6.3); ikisi birlikte iletilirse backend gövdeyi
        // gateway'den farklı çerçeveleyebilir. Değer açıkça null yapılır; aksi halde içerik uzunluğu yeniden hesaplanır.
        if (proxyRequest.Content is { } body
            && incoming.ContainsKey(HeaderNames.TransferEncoding)
            && incoming.ContainsKey(HeaderNames.ContentLength))
        {
            body.Headers.ContentLength = null;
        }

        SetSingle(proxyRequest, GatewayRequestContext.ForwardedForHeaderName, context.ForwardedFor);
        SetSingle(proxyRequest, GatewayRequestContext.ForwardedProtoHeaderName, context.ForwardedProto);
        if (context.ForwardedHost.Length > 0)
        {
            SetSingle(proxyRequest, GatewayRequestContext.ForwardedHostHeaderName, context.ForwardedHost);
        }

        SetSingle(proxyRequest, CorrelationId.HeaderName, context.CorrelationId);
        SetSingle(proxyRequest, HeaderNames.TraceParent, context.TraceParent);
        if (context.TraceState is null)
        {
            RemoveHeader(proxyRequest, HeaderNames.TraceState);
        }
        else
        {
            SetSingle(proxyRequest, HeaderNames.TraceState, context.TraceState);
        }

        if (context.Policies is { } policies)
        {
            await policies.RunBackendRequestAsync(proxyRequest.Headers, cancellationToken).ConfigureAwait(false);
        }

        // İz: backend isteği aşaması geçti, istek upstream'e verilir; upstream span'i yalnız bundan sonra yazılır.
        context.Trace?.MarkUpstreamSent();
    }

    public override async ValueTask<bool> TransformResponseAsync(HttpContext httpContext,
        HttpResponseMessage? proxyResponse, CancellationToken cancellationToken)
    {
        if (proxyResponse is null)
        {
            return await base.TransformResponseAsync(httpContext, proxyResponse, cancellationToken)
                .ConfigureAwait(false);
        }

        // Atılan yanıtın başlığı kopyalanmaz ve politika kancası çalışmaz; YARP gövdeyi okumadan yanıtı kapatır.
        var context = GetContext(httpContext);
        if (ShouldDiscard(httpContext, context, (int)proxyResponse.StatusCode))
        {
            context.DiscardedStatus = (int)proxyResponse.StatusCode;
            return false;
        }

        context.AcceptedStatus = (int)proxyResponse.StatusCode;

        // İz: upstream span'i kabul edilen son yanıtın başlıklarıyla biter; yanıt politikalarının span'leri ondan sonradır.
        context.Trace?.EndUpstream(context.AttemptNumber, completed: true);

        // Yanıt kabul edildi: gövde akışı deadline'a tabi değildir, uzun indirmeler kesilmez (hareketsizlik sınırı
        // timeout_seconds olarak kalır).
        context.Deadline?.Disarm();

        // Yanıt kabul edildi: yarım açık test isteğinin kararı durum koduyla şimdi verilir; gövde aktarımı hedefi
        // rotasyon dışında tutmaz.
        context.Forwarder?.SettleProbe(context, (int)proxyResponse.StatusCode);
        var proxied = await base.TransformResponseAsync(httpContext, proxyResponse, cancellationToken)
            .ConfigureAwait(false);
        var headers = httpContext.Response.Headers;
        foreach (var name in ResponseHopByHop)
        {
            headers.Remove(name);
        }

        if (proxyResponse.Headers.NonValidated.TryGetValues(HeaderNames.Connection, out var connectionValues))
        {
            foreach (var connection in connectionValues)
            {
                RemoveConnectionOptions(connection, ResponseHopByHop, headers,
                    static (responseHeaders, name) => responseHeaders.Remove(name));
            }
        }

        // Atama backend'in değerini ezer; istemci yalnız gateway'in kimliğini görür.
        headers[CorrelationId.HeaderName] = context.CorrelationId;
        if (context.Policies is { } policies)
        {
            // Durum, başlıklar ve gövde olduğu gibi geçer; yalnız çalışan aşama değişir (FR-2.9).
            var status = httpContext.Response.StatusCode;
            await (context.Route?.ErrorCondition.Matches(status) == true
                    ? policies.RunBackendErrorResponseAsync(status, cancellationToken)
                    : policies.RunResponseAsync(cancellationToken))
                .ConfigureAwait(false);
        }

        // Son adım: gövde kopyalanacak. Açık kipte (bütçeli dönüştürücü; T-M9c-DZ-03) baskı altında küçük gövde ön okunur
        // ve bulkhead yuvası istemci yazımı beklenmeden bırakılır (M9c planı ONAY-3); koşul tutmazsa (istek gövdesi
        // sürüyorsa da; 9cG-2) içerik ve ayırma değişmez.
        if (proxied && _readAheadBudget is { } budget)
        {
            ResponseReadAhead.TryWrap(httpContext, context, proxyResponse, budget, _metrics);
        }

        return proxied;
    }

    /// <summary>
    /// Backend isteği kancasından sonra gateway'in yönettiği başlıklar yerinde mi (G-5, docs/politikalar.md "Hata ve
    /// sözleşme ihlali" → <c>managed-header-changed</c>): <c>Host</c> ve <see cref="RequestHopByHop"/> adları yok;
    /// <c>X-Forwarded-For</c>, <c>X-Forwarded-Proto</c>, <c>X-Forwarded-Host</c>, korelasyon, <c>traceparent</c> ve
    /// <c>tracestate</c> gateway'in yazdığı tek değerde ya da yazılmadıysa yok; bu üç X-Forwarded adı dışında
    /// <see cref="ForwardingHeaderNames.ShouldRemove"/>'un sildiği bir ad yok. Ayırma yapmaz.
    /// </summary>
    internal static bool HasManagedHeadersIntact(HttpRequestHeaders headers, GatewayRequestContext context)
    {
        var values = headers.NonValidated;
        if (values.Contains(HeaderNames.Host))
        {
            return false;
        }

        foreach (var name in RequestHopByHop)
        {
            if (values.Contains(name))
            {
                return false;
            }
        }

        if (!HasSingle(values, GatewayRequestContext.ForwardedForHeaderName, context.ForwardedFor)
            || !HasSingle(values, GatewayRequestContext.ForwardedProtoHeaderName, context.ForwardedProto)
            || !HasSingle(values, GatewayRequestContext.ForwardedHostHeaderName,
                context.ForwardedHost.Length > 0 ? context.ForwardedHost : null)
            || !HasSingle(values, CorrelationId.HeaderName, context.CorrelationId)
            || !HasSingle(values, HeaderNames.TraceParent, context.TraceParent)
            || !HasSingle(values, HeaderNames.TraceState, context.TraceState))
        {
            return false;
        }

        foreach (var header in values)
        {
            if (ForwardingHeaderNames.ShouldRemove(header.Key) && !IsWrittenForwardingHeader(header.Key))
            {
                return false;
            }
        }

        return true;
    }

    // Beklenen değer null ise başlık yok olmalıdır; aksi halde tek değerli ve ordinal eşit olmalıdır.
    private static bool HasSingle(HttpHeadersNonValidated headers, string name, string? expected)
    {
        if (!headers.TryGetValues(name, out var values))
        {
            return expected is null;
        }

        if (expected is null || values.Count != 1)
        {
            return false;
        }

        foreach (var value in values)
        {
            return string.Equals(value, expected, StringComparison.Ordinal);
        }

        return false;
    }

    private static bool IsWrittenForwardingHeader(string name) =>
        string.Equals(name, GatewayRequestContext.ForwardedForHeaderName, StringComparison.OrdinalIgnoreCase)
        || string.Equals(name, GatewayRequestContext.ForwardedProtoHeaderName, StringComparison.OrdinalIgnoreCase)
        || string.Equals(name, GatewayRequestContext.ForwardedHostHeaderName, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Yanıt yalnız yeniden deneme yapılabilecekse atılır; aksi halde istemci onu olduğu gibi alır. Karar
    /// <see cref="Upstreams.RetryPolicy.CanAttemptAgain"/>'dedir (3M-4): tekrar oynatılabilirlik yanıt anında denetlenir
    /// (akışlı gövde yanıt geldiğinde çoğunlukla okunmuştur), sonraki gecikme deadline'a sığmalıdır ve retry bütçesinden
    /// birim en son alınır; döngü bu deneme için yeniden almaz. <see cref="GatewayRequestContext.StatusRetryAllowed"/>
    /// denemenin başında isteğin güvenli olduğunu ve deneme hakkı kaldığını içerir.
    /// </summary>
    private bool ShouldDiscard(HttpContext httpContext, GatewayRequestContext context, int status) =>
        context is { StatusRetryAllowed: true, Route.Upstream: { } upstream }
        && upstream.RetryPolicy.CanAttemptAgain(upstream, httpContext, context, default, status, discarded: false,
            safeRequest: true, _timeProvider.GetUtcNow());

    private static GatewayRequestContext GetContext(HttpContext httpContext) =>
        httpContext.Features.Get<GatewayRequestContext>()
        ?? throw new InvalidOperationException(
            "GatewayRequestContext is missing; GatewayRequestContext.Create must run before forwarding.");

    private static void SetSingle(HttpRequestMessage request, string name, string value)
    {
        RemoveHeader(request, name);
        request.Headers.TryAddWithoutValidation(name, value);
    }

    private static void RemoveHeader(HttpRequestMessage request, string name)
    {
        RemoveIfPresent(request.Headers, name);
        if (request.Content is { } content)
        {
            RemoveIfPresent(content.Headers, name);
        }
    }

    // HttpHeaders.Remove geçersiz bir adda ya da koleksiyona ait olmayan bir adda (ör. içerik başlıklarında
    // "Connection") istisna fırlatır; NonValidated.Contains bu durumlarda yalnız false döner.
    private static void RemoveIfPresent(HttpHeaders headers, string name)
    {
        if (headers.NonValidated.Contains(name))
        {
            headers.Remove(name);
        }
    }

    private static void RemoveForwardingHeaders(HttpHeaders headers)
    {
        // Numaralandırma sırasında silme yapılamaz; liste yalnız eşleşen başlık varsa ayrılır.
        List<string>? names = null;
        foreach (var header in headers.NonValidated)
        {
            if (ForwardingHeaderNames.ShouldRemove(header.Key))
            {
                (names ??= []).Add(header.Key);
            }
        }

        if (names is not null)
        {
            foreach (var name in names)
            {
                headers.Remove(name);
            }
        }
    }

    /// <summary>
    /// <paramref name="connection"/> değerinde listelenen başlık adlarını siler (RFC 9110 §7.6.1). Zaten silinmiş
    /// hop-by-hop adları ve "close" atlanır; yaygın "keep-alive" değeri için dize ayrılmaz.
    /// </summary>
    private static void RemoveConnectionOptions<TTarget>(string? connection, string[] alreadyRemoved, TTarget target,
        Action<TTarget, string> remove)
    {
        var rest = connection.AsSpan();
        while (!rest.IsEmpty)
        {
            var comma = rest.IndexOf(',');
            var option = (comma < 0 ? rest : rest[..comma]).Trim();
            rest = comma < 0 ? default : rest[(comma + 1)..];
            if (option.IsEmpty
                || option.Equals("close", StringComparison.OrdinalIgnoreCase)
                || Contains(alreadyRemoved, option))
            {
                continue;
            }

            remove(target, option.ToString());
        }
    }

    private static bool Contains(string[] names, ReadOnlySpan<char> name)
    {
        foreach (var candidate in names)
        {
            if (name.Equals(candidate, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
