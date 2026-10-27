using System.Net.Sockets;
using System.Security.Authentication;

namespace AiConvertor.Agent.Channel;

/// <summary>
/// Taşıma hatasının secret taşımayan alt nedeni (K-035; docs/senkron-protokolu.md "Yenileme hata tablosu ve alarm"):
/// <see cref="Connect"/>, <see cref="Tls"/>, <see cref="Timeout"/>, <see cref="Reset"/> ya da <see cref="Other"/>. Küme
/// kapalıdır; yeni değer sözleşme değişikliğidir.
/// </summary>
internal static class TransportFailures
{
    /// <summary>Bağlantı kurulamadı (<see cref="HttpRequestError.ConnectionError"/>, ad çözümü).</summary>
    internal const string Connect = "connect";

    /// <summary>TLS el sıkışması reddedildi (zincirde <see cref="AuthenticationException"/>).</summary>
    internal const string Tls = "tls";

    /// <summary>Bir süre doldu (bağlantı süresi ya da isteğin 30 sn'lik süresi).</summary>
    internal const string Timeout = "timeout";

    /// <summary>Kurulmuş bağlantı kesildi.</summary>
    internal const string Reset = "reset";

    /// <summary>Öteki taşıma hataları.</summary>
    internal const string Other = "other";

    /// <summary>
    /// Bir taşıma hatasının (<see cref="ControlPlaneChannel.IsTransport"/>) alt nedeni. Zincirdeki türlere ve
    /// <see cref="HttpRequestError"/>'a bakılır, öncelik sırasıyla: <see cref="AuthenticationException"/> → <see cref="Tls"/>;
    /// <see cref="TimeoutException"/> ya da <see cref="OperationCanceledException"/> → <see cref="Timeout"/>;
    /// <see cref="HttpRequestError.ConnectionError"/> ya da <see cref="HttpRequestError.NameResolutionError"/> →
    /// <see cref="Connect"/>; <see cref="HttpRequestError.ResponseEnded"/>, <see cref="HttpRequestError.HttpProtocolError"/>,
    /// <see cref="IOException"/> ya da <see cref="SocketException"/> → <see cref="Reset"/>; öteki → <see cref="Other"/>.
    /// </summary>
    /// <remarks>
    /// İleti okunmaz: iletiler tr-TR'de yerelleşir ve adres taşıyabilir. Çağıranın iptali taşıma hatası değildir ve buraya
    /// gelmez; zincirdeki iptal bir sürenin dolmasıdır (ör. bileşen kanalının bağlantı süresi). Sarılmamış
    /// <see cref="SocketException"/> kurulur kurulmaz sıfırlanan bağlantıdır (Linux; <see cref="ControlPlaneChannel.IsTransport"/>).
    /// </remarks>
    internal static string Classify(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        var (tls, timeout, connect, reset) = (false, false, false, false);
        for (var e = exception; e is not null; e = e.InnerException)
        {
            switch (e)
            {
                case AuthenticationException:
                    tls = true;
                    break;
                case TimeoutException or OperationCanceledException:
                    timeout = true;
                    break;
                case HttpRequestException
                {
                    HttpRequestError: HttpRequestError.ConnectionError or HttpRequestError.NameResolutionError,
                }:
                    connect = true;
                    break;
                case HttpRequestException
                {
                    HttpRequestError: HttpRequestError.ResponseEnded or HttpRequestError.HttpProtocolError,
                }:
                case IOException or SocketException:
                    reset = true;
                    break;
            }
        }

        return tls ? Tls : timeout ? Timeout : connect ? Connect : reset ? Reset : Other;
    }
}
