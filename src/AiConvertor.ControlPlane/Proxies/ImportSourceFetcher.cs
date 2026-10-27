using System.Diagnostics.CodeAnalysis;
using System.Net.Sockets;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.ControlPlane.Hosting;
using AiConvertor.ControlPlane.Http;
using AiConvertor.Core.Outbound;
using Microsoft.Extensions.Logging;
using Microsoft.Net.Http.Headers;

namespace AiConvertor.ControlPlane.Proxies;

/// <summary>
/// API tanımını URL'den çeker (T-M4-10 "URL çekimi"; FR-1.2, MR-15). Handler <see cref="ControlPlaneOutbound"/>'tandır:
/// bağlantı yalnız Outbound Guard'dan geçer ve kontrol düzleminin <c>ControlPlane:Outbound</c> kurallarını kullanır
/// (K-022); loopback yalnız DI'daki <see cref="LoopbackOutboundExemption"/> ile açılır (K-012). Yönlendirme yalnız
/// aynı origin'e izlenir (K-018). Çağıranın başlıkları ve çerezleri iletilmez. Log'a yalnız host ve durum yazılır;
/// URL'nin yolu, sorgusu ve içerik yazılmaz.
/// </summary>
internal sealed partial class ImportSourceFetcher : IDisposable
{
    /// <summary>Çekilen belgenin en büyük boyutu (bayt).</summary>
    internal const int MaxDocumentBytes = 5 * 1024 * 1024;

    internal const int MaxRedirections = 5;

    internal const string AcceptValue = "application/json, application/yaml, text/yaml, */*";

    /// <summary>Ürünün bağlantı süresi (TLS el sıkışması dahil; K-029).</summary>
    internal static readonly TimeSpan DefaultConnectTimeout = TimeSpan.FromSeconds(5);

    /// <summary>Bağlantı, yönlendirmeler ve gövde okuması dahil toplam süre.</summary>
    internal static readonly TimeSpan TotalTimeout = TimeSpan.FromSeconds(30);

    // Uzunluğu bilinmeyen (chunked) gövde için başlangıç tamponu; gerektikçe sınıra kadar büyür.
    private const int InitialBufferSize = 64 * 1024;

    private readonly HttpMessageInvoker _invoker;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<ImportSourceFetcher> _logger;

    /// <param name="options">Giden kurallar (<see cref="ControlPlaneOptions.Outbound"/>).</param>
    /// <param name="timeProvider">Toplam süre sınırının saati.</param>
    /// <param name="logger">Log.</param>
    /// <param name="dnsResolver">DI'da yoksa işletim sisteminin çözücüsü.</param>
    /// <param name="loopbackExemption">Yalnız testler DI ile verir.</param>
    public ImportSourceFetcher(ControlPlaneOptions options, TimeProvider timeProvider, ILogger<ImportSourceFetcher> logger,
        IDnsResolver? dnsResolver = null, LoopbackOutboundExemption? loopbackExemption = null)
        : this(options, timeProvider, logger, dnsResolver, loopbackExemption, DefaultConnectTimeout)
    {
    }

    /// <summary>Bağlantı süresi verilen çekici (K-029). DI public kurucuyu kullanır; bu kurucuyu yalnız testler çağırır.</summary>
    /// <param name="options">Giden kurallar (<see cref="ControlPlaneOptions.Outbound"/>).</param>
    /// <param name="timeProvider">Toplam süre sınırının saati.</param>
    /// <param name="logger">Log.</param>
    /// <param name="dnsResolver">null ise işletim sisteminin çözücüsü.</param>
    /// <param name="loopbackExemption">Yalnız testler verir.</param>
    /// <param name="connectTimeout">Bağlantı süresi (TLS el sıkışması dahil); 1–60 sn.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="connectTimeout"/> 1–60 sn aralığının dışında.</exception>
    internal ImportSourceFetcher(ControlPlaneOptions options, TimeProvider timeProvider,
        ILogger<ImportSourceFetcher> logger, IDnsResolver? dnsResolver, LoopbackOutboundExemption? loopbackExemption,
        TimeSpan connectTimeout)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentNullException.ThrowIfNull(logger);
        _timeProvider = timeProvider;
        _logger = logger;
        ConnectTimeout = connectTimeout;

        // Süre aralığını guard denetler.
        _invoker = new HttpMessageInvoker(ControlPlaneOutbound.CreateHandler(options.Outbound, dnsResolver,
            loopbackExemption, connectTimeout, MaxRedirections));
    }

    /// <summary>Kurucuya verilen bağlantı süresi. Yalnız testler.</summary>
    internal TimeSpan ConnectTimeout { get; }

    /// <summary>Değer userinfo'suz, mutlak bir http ya da https URL'si ise onu verir.</summary>
    internal static bool TryParseUrl(string value, [NotNullWhen(true)] out Uri? url)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (OpenApiEndpointMapper.TryParseHttpUrl(value, out var parsed) && parsed.UserInfo.Length == 0)
        {
            url = parsed;
            return true;
        }

        url = null;
        return false;
    }

    /// <summary>
    /// Belgeyi GET ile çeker ve gövdesini döndürür. 2xx dışı durum (izlenmeyen 3xx dahil), 5 MiB'ı aşan gövde
    /// (Content-Length ya da akış sayımı), bağlantı ya da DNS hatası (sıfırlanan bağlantı dahil) ve 30 sn'lik toplam
    /// süre aşımı 502 ERR-806'dır.
    /// Outbound Guard'ın reddi 422 ERR-805'tir. İstemci bağlantıyı kapatırsa iptal olduğu gibi fırlar.
    /// </summary>
    /// <exception cref="ManagementProblemException">ERR-805 ya da ERR-806.</exception>
    public async Task<byte[]> FetchAsync(Uri url, CancellationToken requestAborted)
    {
        ArgumentNullException.ThrowIfNull(url);
        var host = url.Host;
        using var timeout = new CancellationTokenSource(TotalTimeout, _timeProvider);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token, requestAborted);
        var ct = linked.Token;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.TryAddWithoutValidation(HeaderNames.Accept, AcceptValue);
            using var response = await _invoker.SendAsync(request, ct);
            var status = (int)response.StatusCode;
            if (!response.IsSuccessStatusCode)
            {
                LogFetchStatus(_logger, host, status);
                throw new ManagementProblemException(ManagementErrors.ApiDescriptionUnavailable);
            }

            var length = response.Content.Headers.ContentLength;
            var body = length > MaxDocumentBytes
                ? null
                : await ReadLimitedAsync(await response.Content.ReadAsStreamAsync(ct), length, ct);
            if (body is null)
            {
                LogFetchFailed(_logger, host, "too_large");
                throw new ManagementProblemException(ManagementErrors.ApiDescriptionUnavailable);
            }

            LogFetchStatus(_logger, host, status);
            return body;
        }
        catch (OperationCanceledException) when (!requestAborted.IsCancellationRequested)
        {
            LogFetchFailed(_logger, host, "timeout");
            throw new ManagementProblemException(ManagementErrors.ApiDescriptionUnavailable);
        }
        catch (Exception ex) when (IsFetchFailure(ex))
        {
            // Guard'ın reddi HttpClient zincirinde HttpRequestException'ın içinde gelir.
            if (IsBlocked(ex))
            {
                LogFetchFailed(_logger, host, "blocked");
                throw new ManagementProblemException(ManagementErrors.ApiDescriptionBlocked);
            }

            LogFetchFailed(_logger, host, "connection");
            throw new ManagementProblemException(ManagementErrors.ApiDescriptionUnavailable);
        }
    }

    public void Dispose() => _invoker.Dispose();

    /// <summary>
    /// Çekimin kaynak ya da bağlantı kaynaklı hatası mı: <see cref="HttpRequestException"/>, <see cref="IOException"/>,
    /// <see cref="SocketException"/> ya da <see cref="OutboundBlockedException"/>. Çalışma zamanı sıfırlanan bağlantıda
    /// (Linux'ta RST'den sonra ENOTCONN) soket hatasını sarmadan fırlatabilir; o da 500 değil 502 olur. İptal ayrı işlenir.
    /// </summary>
    internal static bool IsFetchFailure(Exception ex) =>
        ex is HttpRequestException or IOException or SocketException or OutboundBlockedException;

    private static bool IsBlocked(Exception? exception)
    {
        for (; exception is not null; exception = exception.InnerException)
        {
            if (exception is OutboundBlockedException)
            {
                return true;
            }
        }

        return false;
    }

    // Sınırı aşan gövdede null döner; bir fazla baytlık yer sınırı aşan gövdeyi gövdenin sonundan ayırır.
    private static async Task<byte[]?> ReadLimitedAsync(Stream stream, long? length, CancellationToken ct)
    {
        await using (stream)
        {
            var buffer = new byte[length is { } known ? (int)known + 1 : InitialBufferSize];
            var total = 0;
            while (true)
            {
                if (total == buffer.Length)
                {
                    Array.Resize(ref buffer, (int)Math.Min(2L * buffer.Length, MaxDocumentBytes + 1L));
                }

                var read = await stream.ReadAsync(buffer.AsMemory(total), ct);
                if (read == 0)
                {
                    return buffer.AsSpan(0, total).ToArray();
                }

                total += read;
                if (total > MaxDocumentBytes)
                {
                    return null;
                }
            }
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "API description fetch from {Host} returned status {Status}.")]
    private static partial void LogFetchStatus(ILogger logger, string host, int status);

    [LoggerMessage(Level = LogLevel.Warning, Message = "API description fetch from {Host} failed ({Reason}).")]
    private static partial void LogFetchFailed(ILogger logger, string host, string reason);
}
