using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using AiConvertor.Core.Outbound;
using AiConvertor.Core.Sync;

namespace AiConvertor.Agent.Channel;

/// <summary>
/// Agent'ın kontrol düzlemine kanalı (docs/senkron-protokolu.md "Ajan: kayıt ve yenileme", "Ajan: senkron döngüsü";
/// K-012 netleştirmesi): Outbound Guard'ın bileşen handler'ı üzerinde bir <see cref="HttpMessageInvoker"/>. JSON
/// <c>POST</c>'ları kendi 30 sn'lik süresiyle (TimeProvider) sınırlıdır; HTTP 2.0 istenir, sunucu desteklemiyorsa 1.1'e
/// inilir. JSON yanıt gövdesi en çok <see cref="SyncProtocol.MaxJsonBodyBytes"/> bayt okunur; tipli <c>PostAsync</c>'in
/// çağıranı 200 gövdesi için başka sınır verebilir (<c>counters</c>: 1 MiB). <c>GET</c>'lerin süresini
/// çağıran belirler: olay akışı süresizdir ve yalnız HTTP/2 ister. Hata sınıflaması ve geri çekilme hesabı da buradadır;
/// kayıt, yenileme ve senkron aynı kuralı kullanır.
/// </summary>
internal sealed class ControlPlaneChannel : IDisposable
{
    internal const string Transport = "transport";
    internal const string ServerError = "server_error";
    internal const string CaMismatch = "ca_mismatch";
    internal const string ResponseInvalid = "response_invalid";
    internal const string UnexpectedStatusPrefix = "unexpected_status_";
    internal const string TimeoutMessage = "The control plane request timed out.";

    /// <summary>Bir isteğin toplam süresi (bağlantı, TLS, yanıt ve gövde).</summary>
    internal static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(30);

    private static readonly MediaTypeHeaderValue JsonContentType = new("application/json");
    private static readonly MediaTypeWithQualityHeaderValue NdjsonAccept = new(SyncProtocol.NdjsonMediaType);
    private static readonly StringWithQualityHeaderValue GzipEncoding = new("gzip");

    // Uzunluğunu bildirmeyen gövde için başlangıç tamponu; gerektikçe sınıra kadar büyür.
    private const int InitialBodyBufferBytes = 16_384;

    private readonly HttpMessageInvoker _invoker;
    private readonly Uri _baseUrl;
    private readonly TimeProvider _timeProvider;

    /// <param name="guard">Bileşen handler'ını kuran guard.</param>
    /// <param name="tls">Sabitlenmiş kökler, sunucu URI'si ve istemci sertifikası sağlayıcısı.</param>
    /// <param name="baseUrl">Kontrol düzleminin iç adresi.</param>
    /// <param name="timeProvider">İstek süresinin saati.</param>
    /// <param name="handlerOptions">
    /// Bileşen handler'ının bağlantı seçenekleri (K-029); null ise <see cref="OutboundHandlerOptions.Default"/>.
    /// </param>
    internal ControlPlaneChannel(OutboundGuard guard, OutboundTlsSettings tls, Uri baseUrl, TimeProvider timeProvider,
        OutboundHandlerOptions? handlerOptions = null)
        : this(CreateHandler(guard, tls, baseUrl, timeProvider, handlerOptions), baseUrl, timeProvider)
    {
    }

    /// <summary>Verilen handler üzerinde kanal; handler kanalındır. Ağsız birim testleri de bunu kullanır.</summary>
    internal ControlPlaneChannel(HttpMessageHandler handler, Uri baseUrl, TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(handler);
        ArgumentNullException.ThrowIfNull(baseUrl);
        ArgumentNullException.ThrowIfNull(timeProvider);
        _invoker = new HttpMessageInvoker(handler, disposeHandler: true);
        _baseUrl = baseUrl;
        _timeProvider = timeProvider;
    }

    /// <summary>
    /// JSON gövdeli <c>POST</c> gönderir. 200 yanıtının gövdesi en çok <paramref name="maxResponseBytes"/> bayt okunur ve
    /// gevşek okunur; okunamazsa ya da sınırı aşarsa sonuç <see cref="ResponseInvalid"/>'dir. Diğer durumlarda hata gövdesi
    /// en çok <see cref="SyncProtocol.MaxJsonBodyBytes"/> bayt okunur ve kodu <see cref="ErrorCode"/> ile çıkarılır.
    /// </summary>
    /// <param name="maxResponseBytes">
    /// 200 gövdesinin sınırı; 1..<see cref="SyncProtocol.MaxInternalBodyBytes"/> (iç protokolün genel üst sınırı).
    /// Varsayılan <see cref="SyncProtocol.MaxJsonBodyBytes"/>'tır; <c>counters</c>
    /// <see cref="SyncProtocol.MaxCounterBodyBytes"/> verir.
    /// </param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxResponseBytes"/> aralık dışında.</exception>
    /// <exception cref="HttpRequestException">Bağlantı kurulamadı, guard reddetti ya da el sıkışma başarısız.</exception>
    /// <exception cref="SocketException">
    /// Bağlantı kurulur kurulmaz sıfırlandı (Linux; sarılmamış). <see cref="IsTransport"/> taşıma hatası sayar.
    /// </exception>
    /// <exception cref="IOException">Gövde okunurken bağlantı koptu.</exception>
    /// <exception cref="TimeoutException">İstek <see cref="RequestTimeout"/> içinde tamamlanmadı.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal async Task<ChannelResponse<TResponse>> PostAsync<TRequest, TResponse>(
        string path, TRequest body, JsonTypeInfo<TRequest> requestInfo, JsonTypeInfo<TResponse> responseInfo,
        CancellationToken cancellationToken, int maxResponseBytes = SyncProtocol.MaxJsonBodyBytes)
        where TResponse : class
    {
        // Üst sınır, bir çağıranın sınırı yanlışlıkla kaldırmasını önler (SyncJson.TryReadStrict ile aynı kural).
        ArgumentOutOfRangeException.ThrowIfLessThan(maxResponseBytes, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(maxResponseBytes, SyncProtocol.MaxInternalBodyBytes);
        var (status, content) = await PostCoreAsync(path, body, requestInfo, maxResponseBytes, cancellationToken)
            .ConfigureAwait(false);
        if (status != (int)HttpStatusCode.OK)
        {
            return new ChannelResponse<TResponse>(status, null, ErrorCode(status, Span(content)));
        }

        var value = content is { } json ? TryRead(json, responseInfo) : null;
        return new ChannelResponse<TResponse>(status, value, value is null ? ResponseInvalid : null);
    }

    /// <summary>
    /// JSON gövdeli, yanıt gövdesi kullanılmayan <c>POST</c> (ör. <c>report</c>); kurallar diğer
    /// <c>PostAsync</c>'le aynıdır. 200 dışı yanıtın kodu <see cref="ErrorCode"/> ile çıkarılır.
    /// </summary>
    /// <exception cref="HttpRequestException">Bağlantı kurulamadı, guard reddetti ya da el sıkışma başarısız.</exception>
    /// <exception cref="SocketException">
    /// Bağlantı kurulur kurulmaz sıfırlandı (Linux; sarılmamış). <see cref="IsTransport"/> taşıma hatası sayar.
    /// </exception>
    /// <exception cref="IOException">Gövde okunurken bağlantı koptu.</exception>
    /// <exception cref="TimeoutException">İstek <see cref="RequestTimeout"/> içinde tamamlanmadı.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal async Task<ChannelStatus> PostAsync<TRequest>(
        string path, TRequest body, JsonTypeInfo<TRequest> requestInfo, CancellationToken cancellationToken)
    {
        var (status, content) = await PostCoreAsync(path, body, requestInfo, SyncProtocol.MaxJsonBodyBytes,
            cancellationToken).ConfigureAwait(false);
        return new ChannelStatus(status, status == (int)HttpStatusCode.OK ? null : ErrorCode(status, Span(content)));
    }

    /// <summary>
    /// Hazır JSON gövdeli <c>POST</c> (log batch'i; docs/senkron-protokolu.md "Ajan: log gönderimi"). Gövde olduğu gibi
    /// gönderilir ve sıfırlanmaz: çağıran aynı baytları yeniden gönderebilir. Süre ve hata gövdesinin sınırı öteki
    /// <c>PostAsync</c>'lerle aynıdır; 2xx dışı yanıtın kodu <see cref="ErrorCode"/> ile çıkarılır.
    /// </summary>
    /// <exception cref="HttpRequestException">Bağlantı kurulamadı, guard reddetti ya da el sıkışma başarısız.</exception>
    /// <exception cref="SocketException">
    /// Bağlantı kurulur kurulmaz sıfırlandı (Linux; sarılmamış). <see cref="IsTransport"/> taşıma hatası sayar.
    /// </exception>
    /// <exception cref="IOException">Gövde okunurken bağlantı koptu.</exception>
    /// <exception cref="TimeoutException">İstek <see cref="RequestTimeout"/> içinde tamamlanmadı.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal async Task<ChannelStatus> PostBytesAsync(
        string path, ReadOnlyMemory<byte> body, CancellationToken cancellationToken)
    {
        var (status, content) = await SendPostAsync(path, body, SyncProtocol.MaxJsonBodyBytes, cancellationToken)
            .ConfigureAwait(false);
        return new ChannelStatus(status, status is >= 200 and <= 299 ? null : ErrorCode(status, Span(content)));
    }

    /// <summary>
    /// HTTP 2.0 <c>GET</c> gönderir ve yanıtı başlıklar gelince döndürür; gövde okunmamıştır ve yanıt çağıranındır.
    /// Süreyi çağıran <paramref name="cancellationToken"/> ile belirler. <paramref name="versionPolicy"/> olay akışında
    /// <see cref="HttpVersionPolicy.RequestVersionExact"/>'tir (1.1'e inilmez); diğer isteklerde
    /// <see cref="HttpVersionPolicy.RequestVersionOrLower"/>'dır. <paramref name="ndjson"/> verilirse istek
    /// <c>Accept: application/x-ndjson</c> (olay akışı, uzun yoklama), aksi halde <c>Accept-Encoding: gzip</c> taşır
    /// (snapshot ve kimlik kümesi gövdesi gzip'tir, açma çağıranındır). <paramref name="ifNoneMatch"/> verilirse istek
    /// <c>If-None-Match</c> taşır (koşullu çekme; eşleşirse 304).
    /// </summary>
    /// <exception cref="HttpRequestException">
    /// Bağlantı kurulamadı, guard reddetti, el sıkışma başarısız ya da HTTP/2 anlaşılamadı
    /// (<see cref="HttpRequestError.VersionNegotiationError"/>).
    /// </exception>
    /// <exception cref="SocketException">
    /// Bağlantı kurulur kurulmaz sıfırlandı (Linux; sarılmamış). <see cref="IsTransport"/> taşıma hatası sayar.
    /// </exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal async Task<HttpResponseMessage> GetAsync(
        string pathAndQuery, HttpVersionPolicy versionPolicy, bool ndjson, CancellationToken cancellationToken,
        EntityTagHeaderValue? ifNoneMatch = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(_baseUrl, pathAndQuery))
        {
            Version = HttpVersion.Version20,
            VersionPolicy = versionPolicy,
        };
        if (ndjson)
        {
            request.Headers.Accept.Add(NdjsonAccept);
        }
        else
        {
            request.Headers.AcceptEncoding.Add(GzipEncoding);
        }

        if (ifNoneMatch is not null)
        {
            request.Headers.IfNoneMatch.Add(ifNoneMatch);
        }

        return await _invoker.SendAsync(request, cancellationToken).ConfigureAwait(false);
    }

    public void Dispose() => _invoker.Dispose();

    /// <summary>
    /// Yanıt gövdesini en çok <paramref name="maxBytes"/> bayt okur. Sınırı aşan gövde (bildirilen uzunlukla ya da okurken)
    /// tamamı okunmadan tanınır ve null döner.
    /// </summary>
    /// <exception cref="IOException">Gövde okunurken bağlantı koptu (kesik gövde).</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal static async Task<ReadOnlyMemory<byte>?> ReadBodyAsync(
        HttpResponseMessage response, int maxBytes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(response);
        var declared = response.Content.Headers.ContentLength;
        if (declared > maxBytes)
        {
            return null;
        }

        // Bir fazla baytlık yer, sınırı aşan gövdeyi gövdenin sonundan ayırır.
        var buffer = new byte[(int)Math.Min(declared ?? InitialBodyBufferBytes, maxBytes) + 1];
        var length = 0;
        var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        await using (stream.ConfigureAwait(false))
        {
            int read;
            while ((read = await stream.ReadAsync(buffer.AsMemory(length), cancellationToken).ConfigureAwait(false)) > 0)
            {
                length += read;
                if (length > maxBytes)
                {
                    return null;
                }

                if (length == buffer.Length)
                {
                    Array.Resize(ref buffer, (int)Math.Min(2L * buffer.Length, maxBytes + 1L));
                }
            }
        }

        return buffer.AsMemory(0, length);
    }

    /// <summary>
    /// 200 dışı yanıtın kodu: gövde en çok <see cref="SyncProtocol.MaxJsonBodyBytes"/> bayt okunur ve
    /// <see cref="ErrorCode"/>'a verilir.
    /// </summary>
    /// <exception cref="IOException">Gövde okunurken bağlantı koptu.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal static async Task<string> ReadErrorCodeAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        var status = (int)response.StatusCode;
        var content = await ReadBodyAsync(response, SyncProtocol.MaxJsonBodyBytes, cancellationToken).ConfigureAwait(false);
        return ErrorCode(status, Span(content));
    }

    /// <summary>
    /// Hata yanıtının kodu: gövde gevşek okunan <see cref="SyncError"/>'dır ve kodu <see cref="SyncErrorCodes.All"/>'dadır;
    /// gövde yoksa, okunamıyorsa ya da kod bilinmiyorsa <c>unexpected_status_&lt;n&gt;</c>. Bilinmeyen metin olaya
    /// taşınmaz.
    /// </summary>
    internal static string ErrorCode(int status, ReadOnlySpan<byte> body)
    {
        try
        {
            var code = SyncJson.ReadClient(body, SyncJsonContext.Client.SyncError).Code;
            if (SyncErrorCodes.All.Contains(code, StringComparer.Ordinal))
            {
                return code;
            }
        }
        catch (JsonException)
        {
            // Gövde yok ya da SyncError değil.
        }

        return UnexpectedStatusPrefix + status.ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// 200 dışı yanıtın sınıfı: 5xx <see cref="ServerError"/> ve geçicidir; diğerleri kendi koduyla kalıcıdır
    /// (yeniden denemek sonucu değiştirmez).
    /// </summary>
    internal static ChannelFailure StatusFailure(int status, string code) =>
        status >= 500 ? new ChannelFailure(ServerError, Retry: true) : new ChannelFailure(code, Retry: false);

    /// <summary>
    /// Taşıma hatası mı: bağlantı, guard reddi, el sıkışma, kopan gövde, süre aşımı. Çağıranın iptali taşıma hatası
    /// değildir. Sarılmamış <see cref="SocketException"/> da bağlantı hatasıdır: Linux'ta kurulur kurulmaz sıfırlanan
    /// bağlantıda (CP yeniden başlarken ya da TCP'yi kabul edip RST gönderen bir LB) <c>SocketsHttpHandler</c> uç
    /// noktayı <c>ConnectCallback</c>'in dışında okur ve <c>getpeername</c>'in ENOTCONN'u sarılmadan çıkar. Tür
    /// <see cref="IOException"/>'dan türemez; tanınmasaydı döngülerin süzgecinden kaçıp döngüyü durdururdu.
    /// </summary>
    internal static bool IsTransport(Exception exception, CancellationToken cancellationToken) => exception switch
    {
        HttpRequestException or IOException or SocketException or TimeoutException => true,
        OperationCanceledException => !cancellationToken.IsCancellationRequested,
        _ => false,
    };

    /// <summary>Geri çekilme: <paramref name="initial"/>'dan başlar, her hatada ikiye katlanır, <paramref name="max"/>'ta durur.</summary>
    /// <param name="failures">Art arda hata sayısı (1'den başlar).</param>
    internal static TimeSpan Backoff(int failures, TimeSpan initial, TimeSpan max)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(failures, 1);
        var delay = initial;
        for (var i = 1; i < failures && delay < max; i++)
        {
            delay += delay;
        }

        return delay < max ? delay : max;
    }

    // Tipli POST: gövde yazılır, gönderilir ve sonra sıfırlanır.
    private async Task<(int Status, ReadOnlyMemory<byte>? Content)> PostCoreAsync<TRequest>(
        string path, TRequest body, JsonTypeInfo<TRequest> requestInfo, int maxOkBytes,
        CancellationToken cancellationToken)
    {
        var payload = SyncJson.Write(body, requestInfo);
        try
        {
            return await SendPostAsync(path, payload, maxOkBytes, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            // Kayıt isteğinde token secret'ı taşır.
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    // Ortak POST: 30 sn'lik süre, sınırlı yanıt gövdesi (aşımda null), süre dolumu TimeoutException'dır. 200 gövdesinin
    // sınırı çağıranındır; hata gövdeleri her uçta MaxJsonBodyBytes ile okunur.
    private async Task<(int Status, ReadOnlyMemory<byte>? Content)> SendPostAsync(
        string path, ReadOnlyMemory<byte> payload, int maxOkBytes, CancellationToken cancellationToken)
    {
        using var timeout = new CancellationTokenSource(RequestTimeout, _timeProvider);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_baseUrl, path))
            {
                Version = HttpVersion.Version20,
                VersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
                Content = new ReadOnlyMemoryContent(payload) { Headers = { ContentType = JsonContentType } },
            };
            using var response = await _invoker.SendAsync(request, linked.Token).ConfigureAwait(false);
            var limit = response.StatusCode == HttpStatusCode.OK ? maxOkBytes : SyncProtocol.MaxJsonBodyBytes;
            var content = await ReadBodyAsync(response, limit, linked.Token).ConfigureAwait(false);
            return ((int)response.StatusCode, content);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // Süre doldu (ya da handler'ın kendi bağlantı süresi); çağıranın iptali olduğu gibi çıkar.
            throw new TimeoutException(TimeoutMessage);
        }
    }

    // Argümanlar handler kurulmadan önce denetlenir: aksi halde null baseUrl ya da timeProvider, kurulan handler'ı
    // sahipsiz bırakıp ikinci kurucuda fırlardı.
    private static HttpMessageHandler CreateHandler(OutboundGuard guard, OutboundTlsSettings tls, Uri baseUrl,
        TimeProvider timeProvider, OutboundHandlerOptions? handlerOptions)
    {
        ArgumentNullException.ThrowIfNull(guard);
        ArgumentNullException.ThrowIfNull(baseUrl);
        ArgumentNullException.ThrowIfNull(timeProvider);
        return guard.CreateComponentHandler(tls, handlerOptions ?? OutboundHandlerOptions.Default);
    }

    private static ReadOnlySpan<byte> Span(ReadOnlyMemory<byte>? content) => content is { } body ? body.Span : default;

    private static T? TryRead<T>(ReadOnlyMemory<byte> content, JsonTypeInfo<T> typeInfo)
        where T : class
    {
        try
        {
            return SyncJson.ReadClient(content.Span, typeInfo);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}

/// <summary>Kanal yanıtı: 200'de <see cref="Value"/> doludur; aksi <see cref="ErrorCode"/>.</summary>
internal sealed record ChannelResponse<T>(int StatusCode, T? Value, string? ErrorCode)
    where T : class;

/// <summary>Gövdesi kullanılmayan yanıtın durumu; 200 dışında <see cref="ErrorCode"/> doludur.</summary>
internal readonly record struct ChannelStatus(int StatusCode, string? ErrorCode);

/// <summary>Başarısız bir çağrının kodu ve yeniden denenip denenmeyeceği.</summary>
internal readonly record struct ChannelFailure(string Code, bool Retry);
