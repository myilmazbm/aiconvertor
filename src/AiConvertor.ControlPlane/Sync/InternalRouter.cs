using System.Collections.Frozen;
using System.Security.Cryptography.X509Certificates;
using AiConvertor.ControlPlane.Http;
using AiConvertor.Core.Sync;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Sync;

/// <summary>
/// İç dinleyicinin tek işleyicisi (docs/senkron-protokolu.md "İç dinleyici ve iş yükü kimliği"). Yönetim hattının
/// adımları (korelasyon, Host denetimi, kimlik doğrulama, yetkilendirme, problem gövdesi) burada yoktur. Sıra: yol →
/// yöntem → ucun gövde sınırı (<see cref="InternalEndpoint.MaxRequestBodyBytes"/>) → (yalnız
/// <see cref="InternalEndpoint.RequiresWorker"/> uçlarda) sertifika, süre (<see cref="InternalEndpoint.AllowsExpiredCertificate"/>
/// uçta grace; <see cref="IsInGrace"/>) ve kayıt defteri → işleyici. Hata gövdeleri <see cref="SyncResponses"/>'tandır.
/// </summary>
/// <remarks>
/// Bilinçli kabul: iç uç işleyicilerinde sunucu kaynaklı <see cref="IOException"/> beklenmez (depo
/// <c>SqliteException</c> fırlatır; CA ve zarf şifreleme istek anında dosya okumaz). Bu yüzden
/// <see cref="BadHttpRequestException"/> dışındaki her <see cref="IOException"/> istemci kapanışı sayılır
/// (<see cref="ClientAbort.IsClientAbort"/>): yanıt yazılmaz ve olay yalnız Debug düzeyinde loglanır.
/// <see cref="BadHttpRequestException"/>'da 408 (gövde zaman aşımı) yanıtsız kesilir ve
/// <see cref="SyncRejections.RequestTimeout"/> ile sayılır; 413 <c>payload_too_large</c>, öteki gövde hataları 400
/// <c>invalid_request</c> alır.
/// </remarks>
internal sealed partial class InternalRouter
{
    private readonly FrozenDictionary<string, Route> _routes;
    private readonly WorkerRegistry _registry;
    private readonly SyncRejections _rejections;
    private readonly TimeProvider _time;
    private readonly ILogger<InternalRouter> _logger;

    /// <summary>Tabloyu kurar.</summary>
    /// <exception cref="InvalidOperationException">
    /// Aynı (yöntem, yol) iki kez kayıtlı, bir ucun gövde sınırı 1..<see cref="SyncProtocol.MaxInternalBodyBytes"/>
    /// dışında ya da Worker istemeyen bir uç süresi dolmuş sertifikaya izin veriyor.
    /// </exception>
    public InternalRouter(IEnumerable<InternalEndpoint> endpoints, WorkerRegistry registry, SyncRejections rejections,
        TimeProvider time, ILogger<InternalRouter> logger)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        var table = new Dictionary<string, Dictionary<string, InternalEndpoint>>(StringComparer.Ordinal);
        foreach (var endpoint in endpoints)
        {
            if (endpoint.MaxRequestBodyBytes is < 1 or > SyncProtocol.MaxInternalBodyBytes)
            {
                throw new InvalidOperationException(
                    $"Internal endpoint {endpoint.Method} {endpoint.Path} has an invalid request body limit.");
            }

            // Sertifikayı denetlemeyen uçta izin anlamsızdır; yanlış kayıt başlangıçta durur (fail-closed).
            if (endpoint.AllowsExpiredCertificate && !endpoint.RequiresWorker)
            {
                throw new InvalidOperationException(
                    $"Internal endpoint {endpoint.Method} {endpoint.Path} allows expired certificates without a worker.");
            }

            if (!table.TryGetValue(endpoint.Path, out var methods))
            {
                table[endpoint.Path] = methods = new Dictionary<string, InternalEndpoint>(StringComparer.Ordinal);
            }

            if (!methods.TryAdd(endpoint.Method, endpoint))
            {
                throw new InvalidOperationException($"Duplicate internal endpoint: {endpoint.Method} {endpoint.Path}.");
            }
        }

        _routes = table.ToFrozenDictionary(
            pair => pair.Key,
            pair => new Route(
                pair.Value.ToFrozenDictionary(StringComparer.Ordinal),
                string.Join(", ", pair.Value.Keys.Order(StringComparer.Ordinal))),
            StringComparer.Ordinal);
        _registry = registry;
        _rejections = rejections;
        _time = time;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        try
        {
            await DispatchAsync(context);
        }
        catch (BadHttpRequestException ex) when (ex.StatusCode == StatusCodes.Status408RequestTimeout)
        {
            // Gövde en düşük veri hızının altında kaldı (Kestrel 408). Kalıcı bir ret değildir: 400 yazılsaydı Agent
            // gönderimi atardı. Yanıt yazılmaz, bağlantı kesilir; istemci taşıma hatası görür ve yeniden dener. Kod sabit
            // kümedendir; Warning kod başına dakikada bir yazılır (SyncRejections).
            _rejections.Record(SyncRejections.RequestTimeout, context.Connection.RemoteIpAddress, null);
            context.Abort();
        }
        catch (BadHttpRequestException ex) when (!context.Response.HasStarted)
        {
            // Uzunluğunu bildirmeyen gövde okunurken düşürülmüş sınır aşıldı (ya da çerçeve gövdeyi bozuk buldu).
            context.Response.Clear();
            if (ex.StatusCode == StatusCodes.Status413PayloadTooLarge)
            {
                await RejectAsync(context, SyncErrorCodes.PayloadTooLarge, null);
            }
            else
            {
                await SyncResponses.WriteErrorAsync(context, SyncErrorCodes.InvalidRequest);
            }
        }
        catch (Exception ex) when (ClientAbort.IsClientAbort(ex, context))
        {
            // Kimliksiz uçta da sınırsız Error log üretilmesin (MR-15, K-023): istemcinin bitirdiği istek ret değildir,
            // sayılmaz; yanıt yazılmaz, Clear ve Abort da gerekmez. İstisna nesnesi ve mesajı yazılmaz.
            LogClientAborted(_logger, context.Request.Method, context.Request.Path.Value ?? "", ex.GetType().FullName);
        }
        catch (Exception ex)
        {
            // Mesaj, sertifika ve gövde yazılmaz: istisna mesajı secret ya da istek içeriği taşıyabilir.
            LogFailed(_logger, context.Request.Method, context.Request.Path.Value ?? "", ex.GetType().FullName);
            if (context.Response.HasStarted)
            {
                // İkinci bir yanıt yazılamaz; istemci eksik yanıtı tam sanmasın diye bağlantı kesilir.
                context.Abort();
                return;
            }

            // İşleyicinin hatadan önce yazdığı başlıklar istemciye taşınmasın.
            context.Response.Clear();
            await SyncResponses.WriteErrorAsync(context, SyncErrorCodes.InternalError);
        }
    }

    private async Task DispatchAsync(HttpContext context)
    {
        var request = context.Request;
        if (!_routes.TryGetValue(request.Path.Value ?? "", out var route))
        {
            await SyncResponses.WriteErrorAsync(context, SyncErrorCodes.NotFound);
            return;
        }

        if (!route.Methods.TryGetValue(request.Method, out var endpoint))
        {
            context.Response.Headers.Allow = route.Allow;
            await SyncResponses.WriteErrorAsync(context, SyncErrorCodes.MethodNotAllowed);
            return;
        }

        // Kestrel'in 8 MiB sınırı yönetim uçlarıyla ortaktır; iç uçlarda istek başına ucun sınırına düşürülür. Bildirilen
        // uzunluk sınırı aşıyorsa gövde hiç okunmaz.
        if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } bodySize)
        {
            bodySize.MaxRequestBodySize = endpoint.MaxRequestBodyBytes;
        }

        if (request.ContentLength > endpoint.MaxRequestBodyBytes)
        {
            await RejectAsync(context, SyncErrorCodes.PayloadTooLarge, null);
            return;
        }

        WorkerIdentity? worker = null;
        var expired = false;
        if (endpoint.RequiresWorker)
        {
            var certificate = context.Connection.ClientCertificate;
            if (certificate is null)
            {
                await RejectAsync(context, SyncErrorCodes.ClientCertificateRequired, null);
                return;
            }

            // Bağlantı açık kalsa da süre her istekte TimeProvider saatiyle yeniden denetlenir (MR-15).
            var now = _time.GetUtcNow();
            var notAfter = Utc(certificate.NotAfter);
            expired = now >= notAfter;
            if (now < Utc(certificate.NotBefore) || (expired && !IsInGrace(endpoint, notAfter, now)))
            {
                await RejectAsync(context, SyncErrorCodes.ClientCertificateExpired, null);
                return;
            }

            worker = await _registry.AuthorizeAsync(certificate, context.RequestAborted);
            if (worker is null)
            {
                await RejectAsync(context, SyncErrorCodes.WorkerUnknown, Subject(certificate));
                return;
            }
        }

        await endpoint.Handler(new InternalRequest(context, endpoint, worker, expired));
    }

    /// <summary>
    /// Grace renew (K-023 eki): süresi dolmuş sertifika yalnız <see cref="InternalEndpoint.AllowsExpiredCertificate"/> uçta
    /// ve el sıkışmanın kuralıyla (<see cref="InternalTls.IsInGracePeriod"/>, tek yöntem) grace içindeyken kabul edilir. El
    /// sıkışmadan sonra açık kalan bağlantıda grace dolmuşsa da istek reddedilir.
    /// </summary>
    internal static bool IsInGrace(InternalEndpoint endpoint, DateTimeOffset notAfter, DateTimeOffset now) =>
        endpoint.AllowsExpiredCertificate && InternalTls.IsInGracePeriod(notAfter, now);

    private Task RejectAsync(HttpContext context, string code, string? subject)
    {
        _rejections.Record(code, context.Connection.RemoteIpAddress, subject);
        return SyncResponses.WriteErrorAsync(context, code);
    }

    private static string? Subject(X509Certificate2 certificate) =>
        WorkloadIdentity.TryGetWorkerIdentity(certificate, out var environment, out var workerId)
            ? SyncResponses.WorkerSubject(environment, workerId)
            : null;

    private static DateTimeOffset Utc(DateTime value) => new(value.ToUniversalTime(), TimeSpan.Zero);

    [LoggerMessage(Level = LogLevel.Error, Message = "Internal endpoint {Method} {Path} failed ({ExceptionType}).")]
    private static partial void LogFailed(ILogger logger, string method, string path, string? exceptionType);

    // Sınırlama yoktur: Debug varsayılan olarak kapalıdır ve açmak işletmecinin seçimidir.
    [LoggerMessage(Level = LogLevel.Debug,
        Message = "Internal request {Method} {Path} was ended by the client ({ExceptionType}).")]
    private static partial void LogClientAborted(ILogger logger, string method, string path, string? exceptionType);

    /// <summary>Bir yolun yöntemleri ve 405 yanıtının <c>Allow</c> değeri (yöntemler ordinal sıralı).</summary>
    private sealed record Route(FrozenDictionary<string, InternalEndpoint> Methods, string Allow);
}
