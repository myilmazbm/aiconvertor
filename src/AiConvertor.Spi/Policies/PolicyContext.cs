using System.Net;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Spi.Policies;

/// <summary>Politika kancalarına verilen istek bağlamı. Gateway her istek için kurar.</summary>
public sealed class PolicyContext
{
    private readonly Func<CancellationToken, ValueTask<ReadOnlyMemory<byte>>>? _requestBodyReader;

    /// <param name="httpContext">İsteğin HTTP bağlamı.</param>
    /// <param name="clientIp">FR-4.7 ile çözülen istemci adresi.</param>
    /// <param name="correlationId">İsteğin korelasyon kimliği.</param>
    /// <param name="proxyId">Eşleşen proxy'nin kimliği.</param>
    /// <param name="requestBodyReader">
    /// Tamponlanmış istek gövdesinin okuyucusu; yalnız rotadaki bir politika
    /// <see cref="PolicyBodyAccess.ReadRequestBody"/> bildirmişse verilir.
    /// </param>
    public PolicyContext(HttpContext httpContext, IPAddress clientIp, string correlationId, string proxyId,
        Func<CancellationToken, ValueTask<ReadOnlyMemory<byte>>>? requestBodyReader = null)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        ArgumentNullException.ThrowIfNull(clientIp);
        ArgumentNullException.ThrowIfNull(correlationId);
        ArgumentNullException.ThrowIfNull(proxyId);
        HttpContext = httpContext;
        ClientIp = clientIp;
        CorrelationId = correlationId;
        ProxyId = proxyId;
        _requestBodyReader = requestBodyReader;
    }

    /// <summary>İsteğin HTTP bağlamı. İzinli yan etkiler <see cref="IPolicy"/> kancalarında yazılıdır.</summary>
    public HttpContext HttpContext { get; }

    /// <summary>
    /// FR-4.7 ile çözülen istemci adresi; istemci bilinmiyorsa <see cref="IPAddress.IPv6None"/>'dır. Tüm IP tabanlı
    /// politikalar bağlantı adresi yerine bunu kullanır.
    /// </summary>
    public IPAddress ClientIp { get; }

    /// <summary>İsteğin korelasyon kimliği.</summary>
    public string CorrelationId { get; }

    /// <summary>Eşleşen proxy'nin kimliği.</summary>
    public string ProxyId { get; }

    /// <summary>Sıkıştırması açılmış istek gövdesini döndürür (FR-2.10).</summary>
    /// <remarks>
    /// Dönen bellek salt okunurdur ve politikalar arasında paylaşılır. Havuzlu bir tampondur; yalnız istek süresince
    /// geçerlidir, politika onu istek bittikten sonra kullanmaz ya da saklamaz.
    /// </remarks>
    /// <exception cref="InvalidOperationException">Rotadaki hiçbir politika gövde erişimi bildirmemiş.</exception>
    public ValueTask<ReadOnlyMemory<byte>> ReadRequestBodyAsync(CancellationToken cancellationToken)
    {
        // Bildirimsiz okuma bir programlama hatasıdır; senkron fırlatılır ki hata kaynağında görünsün.
        if (_requestBodyReader is null)
        {
            throw new InvalidOperationException("Request body access was not declared by a policy on this route.");
        }

        return _requestBodyReader(cancellationToken);
    }
}
