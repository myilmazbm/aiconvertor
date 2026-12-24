using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Unicode;

namespace AiConvertor.Core.Outbound;

/// <summary>
/// <see cref="OutboundGuard.CreateHandler(OutboundHandlerOptions)"/>'ın ve
/// <see cref="OutboundGuard.CreateComponentHandler(OutboundTlsSettings)"/>'ın döndürdüğü handler. İç
/// <see cref="SocketsHttpHandler"/> dışarıya açılmaz; ayarları (ConnectCallback, proxy) sonradan değiştirilemez.
/// HTTP/3 yolu reddedilir: QUIC bağlantıları <see cref="SocketsHttpHandler.ConnectCallback"/>'ten geçmez ve guard'ın
/// tek denetim noktasını atlardı. Yönlendirmeler burada, yalnız aynı origin'e izlenir.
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

    private readonly HttpMessageInvoker _invoker;

    internal OutboundGuardHandler(
        SocketsHttpHandler innerHandler, int maxAutomaticRedirections, bool requireHttps = false,
        IReadOnlyList<X509Certificate2>? ownedCertificates = null)
    {
        ArgumentNullException.ThrowIfNull(innerHandler);
        ArgumentOutOfRangeException.ThrowIfNegative(maxAutomaticRedirections);
        InnerHandler = innerHandler;
        MaxAutomaticRedirections = maxAutomaticRedirections;
        RequireHttps = requireHttps;
        OwnedCertificates = ownedCertificates ?? [];
        _invoker = new HttpMessageInvoker(innerHandler, disposeHandler: true);
    }

    /// <summary>Yalnız testler içindir (InternalsVisibleTo).</summary>
    internal SocketsHttpHandler InnerHandler { get; }

    /// <summary>İzlenecek en çok yönlendirme; 0 ise istek döngüsüz iç handler'a gider.</summary>
    internal int MaxAutomaticRedirections { get; }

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
    /// Yönlendirme döngüsü: 301, 302, 303, 307 ve 308 yanıtında <c>Location</c> aynı origin'e (şema, host, port)
    /// çıkıyorsa yeni istek aynı invoker'dan gönderilir; en çok <paramref name="maxRedirections"/> yönlendirme
    /// izlenir. İzlenmeyen 3xx ve sınırdan sonra gelen 3xx olduğu gibi döner.
    /// </summary>
    internal static async Task<HttpResponseMessage> SendFollowingRedirectsAsync(
        HttpMessageInvoker invoker, HttpRequestMessage request, int maxRedirections, CancellationToken cancellationToken)
    {
        var response = await invoker.SendAsync(request, cancellationToken).ConfigureAwait(false);
        var current = request;
        for (var followed = 0; followed < maxRedirections; followed++)
        {
            if (CreateRedirectRequest(current, response) is not { } next)
            {
                break;
            }

            // Ara 3xx'in gövdesi okunmaz; bağlantı havuza döner ya da kapanır.
            response.Dispose();
            current = next;
            response = await invoker.SendAsync(current, cancellationToken).ConfigureAwait(false);
        }

        return response;
    }

    /// <summary>İzlenecek yönlendirmenin isteğini kurar; izlenmeyecekse null döner.</summary>
    private static HttpRequestMessage? CreateRedirectRequest(HttpRequestMessage request, HttpResponseMessage response)
    {
        if (request.RequestUri is not { IsAbsoluteUri: true } requestUri
            || ReadLocation(response) is not { } location
            || !TryGetRedirectMethod(response.StatusCode, request, out var method))
        {
            return null;
        }

        // Ağ yolu başvurusu (//host/…) başka bir authority'yi adlandırır; aynı host'u gösterse de izlenmez.
        if (!location.IsAbsoluteUri
            && (location.OriginalString.StartsWith("//", StringComparison.Ordinal)
                || location.OriginalString.StartsWith(@"\\", StringComparison.Ordinal)))
        {
            return null;
        }

        // Yalnız aynı origin: politikaların eklediği secret'lar, Cookie, Authorization ve X-Forwarded-For başka bir
        // host'a gitmez; yeni host için DNS sorgusu ve bağlantı yapılmaz. Şema değişimi (https → http dahil) izlenmez.
        if (!Uri.TryCreate(requestUri, location, out var target) || !IsSameOrigin(target, requestUri))
        {
            return null;
        }

        var next = new HttpRequestMessage(method, target)
        {
            Version = request.Version,
            VersionPolicy = request.VersionPolicy,
        };

        // Yeni istek gövdesizdir: gövdeyi tarif eden Transfer-Encoding ve Expect de düşer (gövdesiz chunked istek
        // SocketsHttpHandler'da reddedilir).
        foreach (var (name, values) in request.Headers.NonValidated)
        {
            if (!string.Equals(name, "Transfer-Encoding", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(name, "Expect", StringComparison.OrdinalIgnoreCase))
            {
                next.Headers.TryAddWithoutValidation(name, values);
            }
        }

        return next;
    }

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

        try
        {
            return Uri.TryCreate(text, UriKind.RelativeOrAbsolute, out var location) ? location : null;
        }
        catch (IndexOutOfRangeException)
        {
            // .NET 10.0.16'da TryCreate, host'u yalnız çift yönlü yazım denetimi olan file adresinde (ör. "file://" ve U+200F)
            // false dönmez, bu istisnayı atar. Sonuç URI olmayan değerinkiyle aynıdır (bkz. IsSameOrigin).
            return null;
        }
    }

    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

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
            : SendFollowingRedirectsAsync(_invoker, request, MaxAutomaticRedirections, cancellationToken);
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

    // 303: GET (HEAD kalır), gövde düşer. 301/302: POST GET olur ve gövde düşer; diğer metotlar gövdesizse korunur.
    // 307/308: metot korunur, yalnız gövdesiz istek izlenir. Akışla gelen gövde yeniden gönderilemez.
    private static bool TryGetRedirectMethod(HttpStatusCode status, HttpRequestMessage request, out HttpMethod method)
    {
        method = request.Method;
        switch (status)
        {
            case HttpStatusCode.SeeOther:
                if (request.Method != HttpMethod.Head)
                {
                    method = HttpMethod.Get;
                }

                return true;

            case HttpStatusCode.MovedPermanently or HttpStatusCode.Found when request.Method == HttpMethod.Post:
                method = HttpMethod.Get;
                return true;

            case HttpStatusCode.MovedPermanently or HttpStatusCode.Found
                or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect:
                return request.Content is null;

            default:
                return false;
        }
    }
}
