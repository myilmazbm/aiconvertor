using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Unicode;
using AiConvertor.Core.Http;

namespace AiConvertor.Core.Outbound;

/// <summary>
/// <see cref="OutboundGuard.CreateHandler(OutboundHandlerOptions)"/>'ın ve
/// <see cref="OutboundGuard.CreateComponentHandler(OutboundTlsSettings)"/>'ın döndürdüğü handler. İç
/// <see cref="SocketsHttpHandler"/> dışarıya açılmaz; ayarları (ConnectCallback, proxy) sonradan değiştirilemez.
/// HTTP/3 yolu reddedilir: QUIC bağlantıları <see cref="SocketsHttpHandler.ConnectCallback"/>'ten geçmez ve guard'ın
/// tek denetim noktasını atlardı. Yönlendirmeler burada izlenir: varsayılan kural aynı origin'dir,
/// <see cref="OutboundHandlerOptions.RedirectOrigins"/> yazılan origin'leri ekler (K-018, K-041).
/// </summary>
/// <remarks>
/// <see cref="DelegatingHandler"/> bilinçli olarak kullanılmaz: public <c>InnerHandler</c> özelliği iç handler'ı
/// değiştirmeye ve ilk istekten önce ayarlarına erişmeye açıktır.
/// </remarks>
internal sealed class OutboundGuardHandler : HttpMessageHandler
{
    internal const string VersionNotAllowedMessage =
        "HTTP/3 and RequestVersionOrHigher are not allowed for outbound requests.";

    internal const string HttpsRequiredMessage = "Component channel requests must use https.";

    // K-041 (l): farklı origin'e giden başlıklar. İzin listesidir: politikaların ve istemcinin eklediği bilinmeyen bir
    // başlık (secret, Cookie, Authorization, X-Forwarded-For, Host) kendiliğinden dışarıda kalır.
    private static readonly FrozenSet<string> CrossOriginHeaders = FrozenSet.Create(StringComparer.OrdinalIgnoreCase,
        "Accept", "Accept-Language", "Accept-Encoding", "User-Agent", "Range", "If-Match", "If-None-Match",
        "If-Modified-Since", "If-Unmodified-Since", "If-Range");

    private static readonly UriCreationOptions NonNormalized =
        new() { DangerousDisablePathAndQueryCanonicalization = true };

    private readonly HttpMessageInvoker _invoker;

    internal OutboundGuardHandler(
        SocketsHttpHandler innerHandler, int maxAutomaticRedirections, bool requireHttps = false,
        IReadOnlyList<X509Certificate2>? ownedCertificates = null, OutboundClientIdentity? clientIdentity = null,
        bool preserveRedirectMethod = false, OutboundOriginSet? redirectOrigins = null)
    {
        ArgumentNullException.ThrowIfNull(innerHandler);
        ArgumentOutOfRangeException.ThrowIfNegative(maxAutomaticRedirections);
        InnerHandler = innerHandler;
        MaxAutomaticRedirections = maxAutomaticRedirections;
        RequireHttps = requireHttps;
        OwnedCertificates = ownedCertificates ?? [];
        ClientIdentity = clientIdentity;
        PreserveRedirectMethod = preserveRedirectMethod;
        RedirectOrigins = redirectOrigins;
        _invoker = new HttpMessageInvoker(innerHandler, disposeHandler: true);
    }

    /// <summary>Yalnız testler içindir (InternalsVisibleTo).</summary>
    internal SocketsHttpHandler InnerHandler { get; }

    /// <summary>İzlenecek en çok yönlendirme; 0 ise istek döngüsüz iç handler'a gider.</summary>
    internal int MaxAutomaticRedirections { get; }

    /// <summary>Bkz. <see cref="OutboundHandlerOptions.PreserveRedirectMethod"/>.</summary>
    internal bool PreserveRedirectMethod { get; }

    /// <summary>Bkz. <see cref="OutboundHandlerOptions.RedirectOrigins"/>.</summary>
    internal OutboundOriginSet? RedirectOrigins { get; }

    /// <summary>
    /// Bileşen kanalı: <c>https</c> dışı (ya da mutlak olmayan) adresli istek bağlantı kurulmadan reddedilir. Sunucu
    /// doğrulaması TLS'e bağlıdır; düz HTTP'de sabitlenmiş kök hiç devreye girmezdi.
    /// </summary>
    internal bool RequireHttps { get; }

    /// <summary>
    /// İç handler'ın zincir politikasına kurulan güven sertifikaları (<see cref="OutboundHandlerOptions.Truststore"/>);
    /// handler'ındır ve <see cref="Dispose(bool)"/>'da bırakılır.
    /// </summary>
    internal IReadOnlyList<X509Certificate2> OwnedCertificates { get; }

    /// <summary>
    /// İç handler'ın sunduğu istemci kimliği (<see cref="OutboundHandlerOptions.ClientIdentity"/>); yoksa null. Sahibi
    /// handler değildir: yalnız bırakılıp bırakılmadığına bakılır.
    /// </summary>
    internal OutboundClientIdentity? ClientIdentity { get; }

    /// <summary>
    /// Yönlendirme döngüsünün varsayılan biçimi: yalnız aynı origin (şema, host, port) izlenir ve akışla gelen gövde
    /// yeniden gönderilmez.
    /// </summary>
    internal static Task<HttpResponseMessage> SendFollowingRedirectsAsync(
        HttpMessageInvoker invoker, HttpRequestMessage request, int maxRedirections, CancellationToken cancellationToken) =>
        SendFollowingRedirectsAsync(
            invoker, request, maxRedirections, preserveMethod: false, redirectOrigins: null, clientIdentity: null,
            cancellationToken);

    /// <summary>
    /// Yönlendirme döngüsü: 301, 302, 303, 307 ve 308 yanıtında izlenen <c>Location</c>'a yeni istek aynı invoker'dan
    /// gönderilir; en çok <paramref name="maxRedirections"/> yönlendirme izlenir. "Aynı origin" bir önceki adımın
    /// origin'idir (K-041 (k)). İzlenmeyen 3xx ve sınırdan sonra gelen 3xx olduğu gibi döner.
    /// </summary>
    /// <param name="invoker">Bütün adımların gönderildiği invoker.</param>
    /// <param name="request">Özgün istek.</param>
    /// <param name="maxRedirections">İzlenecek en çok yönlendirme; bütün adımlar sayılır.</param>
    /// <param name="preserveMethod"><see cref="OutboundHandlerOptions.PreserveRedirectMethod"/>.</param>
    /// <param name="redirectOrigins"><see cref="OutboundHandlerOptions.RedirectOrigins"/>.</param>
    /// <param name="clientIdentity">
    /// <see cref="OutboundHandlerOptions.ClientIdentity"/>; özgün istekten sonraki her adımdan önce bırakılıp bırakılmadığına
    /// bakılır.
    /// </param>
    /// <param name="cancellationToken">Çağıranın iptali.</param>
    internal static async Task<HttpResponseMessage> SendFollowingRedirectsAsync(
        HttpMessageInvoker invoker, HttpRequestMessage request, int maxRedirections, bool preserveMethod,
        OutboundOriginSet? redirectOrigins, OutboundClientIdentity? clientIdentity, CancellationToken cancellationToken)
    {
        // Yeni istek Options'ı taşımaz: gövde özgün istekten bir kez okunur ve bütün korumalı adımlarda kullanılır.
        ReadOnlyMemory<byte>? replayBody = null;
        if (preserveMethod && request.Options.TryGetValue(OutboundGuard.ReplayBody, out var body))
        {
            replayBody = body;
        }

        bool? nonNormalizedUri = null;
        var response = await invoker.SendAsync(request, cancellationToken).ConfigureAwait(false);
        var current = request;
        for (var followed = 0; followed < maxRedirections && IsFollowedStatus(response.StatusCode); followed++)
        {
            // Adres kipi de özgün istekten bir kez okunur, ama ancak yönlendirme gelince: Options tembel kurulur ve ilk
            // okuma nesne ayırır. Kipi kullanmayan rotada yönlendirmesiz yanıt bu yüzden ek ayırma yapmaz (K-042).
            nonNormalizedUri ??= request.Options.TryGetValue(OutboundGuard.NonNormalizedUri, out var marked) && marked;
            if (CreateRedirectRequest(current, response, preserveMethod, replayBody, nonNormalizedUri.Value,
                    redirectOrigins) is not { } next)
            {
                break;
            }

            // Ara 3xx'in gövdesi okunmaz; bağlantı havuza döner ya da kapanır. Gövdesi süren istek bunu önceden öğrenir;
            // gövdesiz 3xx'in kapanması onu kesmez ve bunu da kapanıştan sonra öğrenir.
            var observer = current.Content as IResponseDiscardObserver;
            observer?.OnResponseDiscarding();
            response.Dispose();
            observer?.OnResponseDiscarded();

            // Kimlik önceki adım sürerken bırakılmış olabilir. Sonuç ilk adımdaki denetiminkidir (SendAsync; K-041 (g)).
            if (clientIdentity is { IsReleased: true })
            {
                throw CreateReleasedIdentityException();
            }

            current = next;
            response = await invoker.SendAsync(current, cancellationToken).ConfigureAwait(false);
        }

        return response;
    }

    /// <summary>
    /// İzlenen durum kodlu (<see cref="IsFollowedStatus"/>) yanıttan sonraki isteği kurar; yönlendirme izlenmeyecekse
    /// null döner.
    /// </summary>
    private static HttpRequestMessage? CreateRedirectRequest(
        HttpRequestMessage request, HttpResponseMessage response, bool preserveMethod, ReadOnlyMemory<byte>? replayBody,
        bool nonNormalizedUri, OutboundOriginSet? redirectOrigins)
    {
        if (request.RequestUri is not { IsAbsoluteUri: true } requestUri
            || !TryResolveTarget(requestUri, response, nonNormalizedUri, redirectOrigins, out var target,
                out var sameOrigin))
        {
            return null;
        }

        var method = request.Method;
        HttpContent? content = null;
        if (preserveMethod && sameOrigin)
        {
            // Gövde önceki adımın içeriğine bakılarak taşınır: içeriksiz istek içeriksiz kalır, farklı origin'e geçerken
            // bırakılan gövde bu yüzden zincirde geri gelmez.
            if (request.Content is { } sent)
            {
                if (replayBody is not { } body)
                {
                    // Fail-closed: gövdenin baytları yoksa istek gövdesiz ya da başka metotla yinelenmez.
                    return null;
                }

                content = CreateReplayContent(sent, body);
            }
        }
        else
        {
            // Boş ReplayBody isteğin gövdesiz olduğunu söyler: YARP Content-Length: 0 için de içerik nesnesi atar.
            var hasBody = request.Content is not null && replayBody is not { IsEmpty: true };
            if (!TryGetRedirectMethod(response.StatusCode, request.Method, hasBody, out method)
                || (!sameOrigin && method != HttpMethod.Get && method != HttpMethod.Head))
            {
                return null;
            }
        }

        var next = new HttpRequestMessage(method, target)
        {
            Version = request.Version,
            VersionPolicy = request.VersionPolicy,
            Content = content,
        };

        // Transfer-Encoding ve Expect hiçbir adımda taşınmaz: yeni istek gövdesizdir (gövdesiz chunked istek
        // SocketsHttpHandler'da reddedilir) ya da gövdesi Content-Length ile gider.
        foreach (var (name, values) in request.Headers.NonValidated)
        {
            if (sameOrigin
                ? !string.Equals(name, "Transfer-Encoding", StringComparison.OrdinalIgnoreCase)
                    && !string.Equals(name, "Expect", StringComparison.OrdinalIgnoreCase)
                : CrossOriginHeaders.Contains(name))
            {
                next.Headers.TryAddWithoutValidation(name, values);
            }
        }

        return next;
    }

    /// <summary>
    /// Yanıtın <c>Location</c> değeri; yoksa ya da URI değilse null. İç handler başlığı ISO-8859-1 okur; ASCII dışı değer
    /// geçerli UTF-8 baytlarıysa UTF-8, değilse ISO-8859-1 çözülür. ASCII dışı değer birden çoksa null'dır.
    /// </summary>
    private static Uri? ReadLocation(HttpResponseMessage response)
    {
        if (!response.Headers.NonValidated.TryGetValues("Location", out var values)
            || Ascii.IsValid(values.ToString()))
        {
            return response.Headers.Location;
        }

        // Headers.Location burada okunmaz: okuma ham değeri normalleştirilmiş biçimle değiştirir ve izlenmeyen
        // yönlendirmede istemci özgün baytları alamazdı.
        if (values.Count != 1)
        {
            return null;
        }

        var text = values.ToString();
        if (!text.AsSpan().ContainsAnyExceptInRange('\0', '\u00FF'))
        {
            var bytes = Encoding.Latin1.GetBytes(text);
            text = Utf8.IsValid(bytes) ? Encoding.UTF8.GetString(bytes) : text;
        }

        return Uri.TryCreate(text, UriKind.RelativeOrAbsolute, out var location) ? location : null;
    }

    /// <summary>
    /// <c>Location</c>'ı normalleştirmeden mutlak adrese çevirir (K-042 (m)); izlenmeyecekse null döner. Yalnız mutlak
    /// URL ve tek <c>/</c> ile başlayan yol kabul edilir; fragment atılır. Metin başlığın ham değerinden okunur, çünkü
    /// başlığın <see cref="Uri"/> değeri normalleştirilmiştir.
    /// </summary>
    private static Uri? GetNonNormalizedLocation(Uri requestUri, HttpResponseMessage response)
    {
        if (!response.Headers.NonValidated.TryGetValues("Location", out var values) || values.Count != 1)
        {
            return null;
        }

        var text = values.ToString();
        var fragment = text.IndexOf('#', StringComparison.Ordinal);
        if (fragment >= 0)
        {
            text = text[..fragment];
        }

        // Karakter kuralı sorguyu da kapsar: bu kipte .NET metni kodlamaz ve boşluk istek satırını bölerdi.
        var query = text.IndexOf('?', StringComparison.Ordinal);
        if (!RawUriRules.IsAllowed(text)
            || text.AsSpan(0, query < 0 ? text.Length : query).Contains('\\')
            || text is ['/', '/', ..])
        {
            return null;
        }

        var address = text is ['/', ..] ? requestUri.GetLeftPart(UriPartial.Authority) + text : text;
        if (!Uri.TryCreate(address, NonNormalized, out var location)
            || RawUriRules.HasDotSegment(location.AbsolutePath))
        {
            return null;
        }

        if (location.AbsolutePath.Length == 0)
        {
            // Bu kip yolsuz adrese "/" eklemez. Kurulamayan adres null'dır ve izlenmez.
            _ = Uri.TryCreate(location.GetLeftPart(UriPartial.Authority) + "/" + location.Query, NonNormalized,
                out location);
        }

        return location;
    }

    /// <summary>
    /// Yanıtın <c>Location</c>'ını okur ve önceki adımın adresine göre çözer. Aynı origin daima, farklı origin yalnız
    /// <paramref name="redirectOrigins"/>'teyse izlenir (K-041 (k)). false dönen adımda DNS sorgusu ve bağlantı yapılmaz.
    /// </summary>
    private static bool TryResolveTarget(
        Uri requestUri, HttpResponseMessage response, bool nonNormalizedUri, OutboundOriginSet? redirectOrigins,
        [NotNullWhen(true)] out Uri? target, out bool sameOrigin)
    {
        target = null;
        sameOrigin = false;
        Uri? location;
        try
        {
            location = nonNormalizedUri ? GetNonNormalizedLocation(requestUri, response) : ReadLocation(response);
            if (location is null || IsNetworkPathReference(location)
                || !Uri.TryCreate(requestUri, location, out target))
            {
                return false;
            }
        }
        catch (IndexOutOfRangeException)
        {
            // .NET 10.0.16'da TryCreate, host'u yalnız çift yönlü yazım denetimi olan file adresinde (ör. "file://" ve U+200F)
            // false dönmez, bu istisnayı atar. Sonuç URI olmayan değerinkiyle aynıdır (bkz. IsSameOrigin). Hata metni URI'ye
            // çevirirken görüldü; değeri çözen ikinci çağrı aynı ayrıştırıcıyı kullandığı için o da korunur.
            return false;
        }

        sameOrigin = IsSameOrigin(target, requestUri);
        if (sameOrigin)
        {
            return true;
        }

        // Uri "\/host" ve sekmeyle başlayan "//host" yazımlarını da ağ yolu sayar; yukarıdaki önek denetimi onları görmez.
        // Göreli başvuru bu yüzden hiçbir yazımda origin değiştiremez.
        return redirectOrigins is not null
            && location.IsAbsoluteUri
            && target.UserInfo.Length == 0
            && (IsHttps(target) || !IsHttps(requestUri))
            && redirectOrigins.Contains(target);
    }

    // Ağ yolu başvurusu (//host/…) başka bir authority'yi adlandırır; aynı host'u gösterse de izlenmez.
    private static bool IsNetworkPathReference(Uri location) =>
        !location.IsAbsoluteUri
        && (location.OriginalString.StartsWith("//", StringComparison.Ordinal)
            || location.OriginalString.StartsWith(@"\\", StringComparison.Ordinal));

    private static bool IsSameOrigin(Uri target, Uri requestUri)
    {
        if (!string.Equals(target.Scheme, requestUri.Scheme, StringComparison.OrdinalIgnoreCase)
            || target.Port != requestUri.Port)
        {
            return false;
        }

        try
        {
            return string.Equals(target.IdnHost, requestUri.IdnHost, StringComparison.OrdinalIgnoreCase);
        }
        catch (UriFormatException)
        {
            // Uri bazı ASCII dışı host'ları (ör. U+00AD) kabul eder ama IdnHost onlarda istisna atar. Değeri istemci,
            // backend'in yansıttığı bir başlıkla üretebilir: istek düşmez ve hedef suçlanmaz, 3xx istemciye döner.
            return false;
        }
    }

    private static bool IsHttps(Uri uri) =>
        string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);

    // K-041 (j): yeniden gönderilen gövde Content-Length ile gider; öteki içerik başlıkları olduğu gibi taşınır.
    private static ReadOnlyMemoryContent CreateReplayContent(HttpContent sent, ReadOnlyMemory<byte> body)
    {
        var content = new ReadOnlyMemoryContent(body);
        foreach (var (name, values) in sent.Headers.NonValidated)
        {
            if (!string.Equals(name, "Content-Length", StringComparison.OrdinalIgnoreCase))
            {
                content.Headers.TryAddWithoutValidation(name, values);
            }
        }

        content.Headers.ContentLength = body.Length;
        return content;
    }

    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        // K-041 (g): denetim ConnectCallback'te değil buradadır. Havuzdaki açık bağlantı geri çağrıyı çağırmaz ve istek
        // bırakılmış kimlikle giderdi. Yönlendirme döngüsü denetimi her adımda yineler.
        if (ClientIdentity is { IsReleased: true })
        {
            return Task.FromException<HttpResponseMessage>(CreateReleasedIdentityException());
        }

        // RequestVersionOrHigher, 1.1 ya da 2.0 sürümlü istekte bile HTTPS'te HTTP/3'ün seçilmesine izin verir.
        // Yönlendirme isteği sürümü ve politikayı kopyaladığı için ret her hop'ta geçerlidir.
        if (request.Version.Major >= 3 || request.VersionPolicy == HttpVersionPolicy.RequestVersionOrHigher)
        {
            return Task.FromException<HttpResponseMessage>(
                new HttpRequestException(HttpRequestError.VersionNegotiationError, VersionNotAllowedMessage));
        }

        if (RequireHttps
            && !(request.RequestUri is { IsAbsoluteUri: true } uri
                && string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
        {
            return Task.FromException<HttpResponseMessage>(new HttpRequestException(HttpsRequiredMessage));
        }

        return MaxAutomaticRedirections == 0
            ? _invoker.SendAsync(request, cancellationToken)
            : SendFollowingRedirectsAsync(_invoker, request, MaxAutomaticRedirections, PreserveRedirectMethod,
                RedirectOrigins, ClientIdentity, cancellationToken);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            // Invoker iç handler'ı da kapatır (disposeHandler: true); politika sertifikaları ondan sonra bırakılır.
            _invoker.Dispose();
            foreach (var certificate in OwnedCertificates)
            {
                certificate.Dispose();
            }
        }

        base.Dispose(disposing);
    }

    private static HttpRequestException CreateReleasedIdentityException() =>
        new(OutboundClientIdentityException.ReleasedMessage, new OutboundClientIdentityException());

    private static bool IsFollowedStatus(HttpStatusCode status) =>
        status is HttpStatusCode.MovedPermanently or HttpStatusCode.Found or HttpStatusCode.SeeOther
            or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect;

    // 303: GET (HEAD kalır), gövde düşer. 301/302: POST GET olur ve gövde düşer; diğer metotlar gövdesizse korunur.
    // 307/308: metot korunur, yalnız gövdesiz istek izlenir. Akışla gelen gövde yeniden gönderilemez. PreserveRedirectMethod
    // aynı origin'de bu tablonun yerine geçer.
    private static bool TryGetRedirectMethod(
        HttpStatusCode status, HttpMethod requestMethod, bool hasBody, out HttpMethod method)
    {
        method = requestMethod;
        switch (status)
        {
            case HttpStatusCode.SeeOther:
                if (requestMethod != HttpMethod.Head)
                {
                    method = HttpMethod.Get;
                }

                return true;

            case HttpStatusCode.MovedPermanently or HttpStatusCode.Found when requestMethod == HttpMethod.Post:
                method = HttpMethod.Get;
                return true;

            case HttpStatusCode.MovedPermanently or HttpStatusCode.Found
                or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect:
                return !hasBody;

            default:
                return false;
        }
    }
}
