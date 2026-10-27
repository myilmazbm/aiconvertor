using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Unicode;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.Api.Contracts.TestConsole;
using AiConvertor.ControlPlane.Hosting;
using AiConvertor.ControlPlane.Http;
using AiConvertor.ControlPlane.Testing;
using AiConvertor.Core.Outbound;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.TestConsole;

/// <summary>
/// Test konsolunun isteğini ortamın erişim adresine gönderir (FR-11.4 çekirdeği; K-037 (h) seçenek A). Handler
/// <see cref="ControlPlaneOutbound"/>'tandır: bağlantı yalnız Outbound Guard'dan geçer ve <c>ControlPlane:Outbound</c>
/// kurallarını kullanır (K-022 emsali); loopback yalnız DI'daki <see cref="LoopbackOutboundExemption"/> ile açılır
/// (K-012). Yönlendirme izlenmez. Log'a yalnız ortam, metot, durum kodu, süre ve ret nedeni yazılır; başlık değerleri,
/// gövde ve sorgu yazılmaz.
/// </summary>
internal sealed partial class TestRequestSender : IDisposable
{
    /// <summary>Yanıt gövdesinin okunan en büyük öneki (bayt).</summary>
    internal const int MaxResponseBodyBytes = 65_536;

    /// <summary>Yanıtta döndürülen en çok başlık değeri.</summary>
    internal const int MaxResponseHeaders = 100;

    /// <summary>Ürünün bağlantı süresi (TLS el sıkışması dahil).</summary>
    internal static readonly TimeSpan DefaultConnectTimeout = TimeSpan.FromSeconds(10);

    /// <summary>Bağlantı, gönderim, yanıt başlıkları ve gövde önekinin okunması dahil toplam süre.</summary>
    internal static readonly TimeSpan TotalTimeout = TimeSpan.FromSeconds(30);

    private readonly HttpMessageInvoker _invoker;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<TestRequestSender> _logger;

    /// <summary>
    /// DI kurucusu: <paramref name="dnsResolver"/>, <paramref name="loopbackExemption"/> ve
    /// <paramref name="testOptions"/>'ı yalnız testler kaydeder. Seçenek yoksa süre <see cref="DefaultConnectTimeout"/>'tur.
    /// </summary>
    public TestRequestSender(ControlPlaneOptions options, TimeProvider timeProvider, ILogger<TestRequestSender> logger,
        IDnsResolver? dnsResolver = null, LoopbackOutboundExemption? loopbackExemption = null,
        TestRequestSenderOptions? testOptions = null)
        : this(options, timeProvider, logger, dnsResolver, loopbackExemption,
            testOptions?.ConnectTimeout ?? DefaultConnectTimeout)
    {
    }

    /// <summary>Bağlantı süresi verilen gönderici (K-029 emsali); yalnız testler çağırır. Süre 1–60 sn'dir.</summary>
    internal TestRequestSender(ControlPlaneOptions options, TimeProvider timeProvider, ILogger<TestRequestSender> logger,
        IDnsResolver? dnsResolver, LoopbackOutboundExemption? loopbackExemption, TimeSpan connectTimeout)
    {
        ArgumentNullException.ThrowIfNull(options);
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        ConnectTimeout = connectTimeout;

        // Yönlendirme izlenmez: 3xx yanıt olduğu gibi döner.
        _invoker = new HttpMessageInvoker(ControlPlaneOutbound.CreateHandler(options.Outbound, dnsResolver,
            loopbackExemption, connectTimeout, maxAutomaticRedirections: 0));
    }

    /// <summary>Kurucuya verilen bağlantı süresi. Yalnız testler.</summary>
    internal TimeSpan ConnectTimeout { get; }

    /// <summary>
    /// İsteği gönderir ve backend'in yanıtını döndürür; her durum kodu (3xx ve 5xx dahil) yanıttır. Outbound Guard'ın
    /// reddi 422 ERR-809, bağlantı ve G/Ç hatası (bağlantı süresinin dolması dahil) 502 ERR-810,
    /// <see cref="TotalTimeout"/>'un dolması 504 ERR-811'dir (<see cref="ManagementProblemException"/>). Gönderim
    /// istemcinin iptaline bağlı değildir: denenen her isteğin sonucu bilinir ve audit'e yazılır.
    /// </summary>
    public async Task<TestResponse> SendAsync(string environment, string method, Uri target,
        IReadOnlyList<TestHeader> headers, byte[]? body)
    {
        var traceParent = CreateTraceParent(out var traceId);
        using var request = CreateRequest(method, target, headers, body, traceParent);
        using var timeout = new CancellationTokenSource(TotalTimeout, _timeProvider);
        var started = _timeProvider.GetTimestamp();
        try
        {
            using var response = await _invoker.SendAsync(request, timeout.Token);
            var (responseBody, encoding, truncated) = await ReadBodyPrefixAsync(response.Content, timeout.Token);
            var duration = _timeProvider.GetElapsedTime(started).TotalMilliseconds;
            var status = (int)response.StatusCode;
            LogSent(_logger, environment, method, status, duration);
            return new TestResponse
            {
                Status = status,
                // Yanıt başlıkları, sonra içerik başlıkları; her değer ayrı öğedir.
                Headers = response.Headers.NonValidated.Concat(response.Content.Headers.NonValidated)
                    .SelectMany(h => h.Value, (h, value) => new TestHeader { Name = h.Key, Value = value })
                    .Take(MaxResponseHeaders)
                    .ToList(),
                Body = responseBody,
                BodyEncoding = encoding,
                BodyTruncated = truncated,
                DurationMs = duration,
                TraceId = traceId,
                Url = target.AbsoluteUri,
            };
        }
        catch (OperationCanceledException) when (timeout.IsCancellationRequested)
        {
            LogFailed(_logger, environment, method, "timeout");
            throw new ManagementProblemException(ManagementErrors.TestRequestTimedOut);
        }
        catch (Exception ex) when (IsSendFailure(ex))
        {
            // Guard'ın reddi HttpClient zincirinde HttpRequestException'ın içinde gelir.
            var blocked = IsBlocked(ex);
            LogFailed(_logger, environment, method, blocked ? "blocked" : "connection");
            throw new ManagementProblemException(
                blocked ? ManagementErrors.TestRequestBlocked : ManagementErrors.TestRequestFailed);
        }
    }

    public void Dispose() => _invoker.Dispose();

    /// <summary>W3C <c>traceparent</c>: <c>00-&lt;32 hex&gt;-&lt;16 hex&gt;-01</c>, küçük harf; iki kimlik de sıfır değildir.</summary>
    internal static string CreateTraceParent(out string traceId)
    {
        Span<byte> random = stackalloc byte[24];
        do
        {
            RandomNumberGenerator.Fill(random);
        }
        while (!random[..16].ContainsAnyExcept((byte)0) || !random[16..].ContainsAnyExcept((byte)0));

        traceId = Convert.ToHexStringLower(random[..16]);
        return "00-" + traceId + "-" + Convert.ToHexStringLower(random[16..]) + "-01";
    }

    /// <summary>
    /// HTTP/1.1 (<see cref="HttpVersionPolicy.RequestVersionOrLower"/>) isteği. İstek başlığı olarak eklenemeyen başlıklar
    /// (<c>Content-*</c>; çalışma zamanının içerik başlığı saydığı <c>Allow</c>, <c>Expires</c>, <c>Last-Modified</c>)
    /// gövdeye konur; gövde yoksa 0 baytlık gövde kurulur. İçerik tipi yalnız kullanıcı verirse gönderilir.
    /// </summary>
    internal static HttpRequestMessage CreateRequest(string method, Uri target, IReadOnlyList<TestHeader> headers,
        byte[]? body, string traceParent)
    {
        var request = new HttpRequestMessage(new HttpMethod(method), target)
        {
            Version = HttpVersion.Version11,
            VersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
        };
        HttpContent? content = body is null ? null : new ByteArrayContent(body);
        foreach (var header in headers)
        {
            if (header.Name.StartsWith("Content-", StringComparison.OrdinalIgnoreCase)
                || !request.Headers.TryAddWithoutValidation(header.Name, header.Value))
            {
                content ??= new ByteArrayContent([]);
                content.Headers.TryAddWithoutValidation(header.Name, header.Value);
            }
        }

        request.Content = content;
        request.Headers.TryAddWithoutValidation("traceparent", traceParent);
        return request;
    }

    /// <summary>
    /// Gövde önekinin kararı: kesilen önekin sonundaki yarım UTF-8 dizisi atılır; kalan geçerli UTF-8 ise metin, değilse
    /// önekin tamamı base64'tür. Kesilmeyen gövdede yarım dizi geçersizdir.
    /// </summary>
    internal static (string Body, string Encoding) DecodeBody(ReadOnlySpan<byte> prefix, bool truncated)
    {
        // UTF-16 kod birimi sayısı UTF-8 bayt sayısını aşmaz.
        var chars = new char[prefix.Length];
        var status = Utf8.ToUtf16(prefix, chars, out _, out var written, replaceInvalidSequences: false,
            isFinalBlock: !truncated);
        return status == OperationStatus.Done || (truncated && status == OperationStatus.NeedMoreData)
            ? (new string(chars, 0, written), TestBodyEncodings.Text)
            : (Convert.ToBase64String(prefix), TestBodyEncodings.Base64);
    }

    /// <summary>
    /// Bağlantı ya da G/Ç hatası mı: <see cref="HttpRequestException"/>, <see cref="IOException"/>,
    /// <see cref="SocketException"/>, <see cref="OutboundBlockedException"/> ya da bağlantı süresinin dolması (çalışma
    /// zamanı onu <see cref="OperationCanceledException"/> olarak verir). Toplam süre ondan önce ayrı işlenir.
    /// </summary>
    internal static bool IsSendFailure(Exception ex) =>
        ex is HttpRequestException or IOException or SocketException or OutboundBlockedException
            or OperationCanceledException;

    // En çok MaxResponseBodyBytes okunur; bir fazla bayt sınırı aşan gövdeyi ayırır, kalanı okunmaz. Gövdesizde null.
    private static async Task<(string? Body, string Encoding, bool Truncated)> ReadBodyPrefixAsync(HttpContent content,
        CancellationToken ct)
    {
        var buffer = new byte[MaxResponseBodyBytes + 1];
        var total = 0;
        await using (var stream = await content.ReadAsStreamAsync(ct))
        {
            int read;
            while (total < buffer.Length && (read = await stream.ReadAsync(buffer.AsMemory(total), ct)) > 0)
            {
                total += read;
            }
        }

        if (total == 0)
        {
            return (null, TestBodyEncodings.Text, false);
        }

        var truncated = total > MaxResponseBodyBytes;
        var (body, encoding) = DecodeBody(buffer.AsSpan(0, Math.Min(total, MaxResponseBodyBytes)), truncated);
        return (body, encoding, truncated);
    }

    private static bool IsBlocked(Exception? exception) =>
        exception is not null && (exception is OutboundBlockedException || IsBlocked(exception.InnerException));

    [LoggerMessage(EventId = 1, EventName = "TestRequestSent", Level = LogLevel.Information,
        Message = "Test request to environment {Environment} ({Method}) returned status {Status} in {DurationMs} ms.")]
    private static partial void LogSent(ILogger logger, string environment, string method, int status, double durationMs);

    [LoggerMessage(EventId = 2, EventName = "TestRequestFailed", Level = LogLevel.Warning,
        Message = "Test request to environment {Environment} ({Method}) failed ({Reason}).")]
    private static partial void LogFailed(ILogger logger, string environment, string method, string reason);
}
