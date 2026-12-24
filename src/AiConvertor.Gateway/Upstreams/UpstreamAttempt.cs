using AiConvertor.Core.Outbound;
using Yarp.ReverseProxy.Forwarder;

namespace AiConvertor.Gateway.Upstreams;

/// <summary>Bir upstream denemesinin sınıfı; hedef durumuna ve yeniden deneme uygunluğuna (T-M3-08) temel olur.</summary>
internal enum UpstreamAttemptKind
{
    /// <summary>Yanıt alındı; durum 500'ün altında.</summary>
    Success,

    /// <summary>Yanıt alındı; durum 500 ya da üstü.</summary>
    ServerError,

    /// <summary>Bağlantı kurulamadı: reddedildi, ad çözülemedi ya da bağlantı zaman aşımına uğradı.</summary>
    ConnectFailure,

    /// <summary>Bağlantıdan sonra yanıt beklenirken zaman aşımı.</summary>
    Timeout,

    /// <summary>Diğer iletim hataları (ör. bağlantı koptu, bozuk yanıt).</summary>
    TransportFailure,

    /// <summary>Outbound Guard bağlantıyı reddetti; hedefin sağlığı hakkında bilgi vermez.</summary>
    Blocked,

    /// <summary>İstemci gitti ya da istemcinin gövdesi hatalı; hedef suçlanmaz.</summary>
    ClientSide,

    /// <summary>İsteğin toplam süre sınırı (deadline) doldu; hedef suçlanmaz ve yeniden deneme yapılmaz.</summary>
    DeadlineExceeded,
}

/// <summary>
/// Deneme sonucunun sınıflandırılması ve hedef durumu sonucuna çevrilmesi. Kurallar: docs/snapshot-bicimi.md → "Hedef
/// durumu ve failover". İstek yolundadır; ayırma yapmaz.
/// </summary>
internal static class UpstreamAttempt
{
    // İstisna zinciri beklenmedik biçimde derin olabilir; arama sınırlıdır.
    private const int MaxExceptionDepth = 16;

    // HTTP istemcisinin iç tipi ve iletisi (.NET 10.0.16'da ölçüldü); bkz. ExceedsResponseHeaderLimit.
    private const string HpackExceptionName = "System.Net.Http.HPack.HPackDecodingException";
    private const string HpackLimitMessage = "The HTTP headers length exceeded the set limit of ";

    /// <summary>
    /// Denemeyi sınıflandırır. Sırayla: istemci iptali, dolmuş deadline, istemci tarafı iletim hatası, Outbound Guard
    /// reddi, alınan yanıtın durumu, bağlantı hatası, zaman aşımı; kalan hatalar
    /// <see cref="UpstreamAttemptKind.TransportFailure"/>'dır.
    /// </summary>
    /// <param name="error">YARP'ın döndürdüğü hata.</param>
    /// <param name="exception">YARP'ın hata özelliğindeki istisna; yoksa null.</param>
    /// <param name="statusCode">Yanıt durumu; yalnız <see cref="ForwarderError.None"/>'da kullanılır.</param>
    /// <param name="clientAborted">İstemci bağlantısı kapandı mı.</param>
    /// <param name="deadlineExpired">
    /// İsteğin deadline'ı doldu mu (<see cref="Forwarding.RequestDeadline.IsExpired"/>). Deadline YARP'a verilen belirteci
    /// iptal eder; YARP bunu <see cref="ForwarderError.RequestCanceled"/> ya da
    /// <see cref="ForwarderError.RequestTimedOut"/> olarak bildirir ve hedef suçlanmamalıdır.
    /// </param>
    public static UpstreamAttemptKind Classify(ForwarderError error, Exception? exception, int statusCode,
        bool clientAborted, bool deadlineExpired = false)
    {
        if (clientAborted)
        {
            return UpstreamAttemptKind.ClientSide;
        }

        if (deadlineExpired)
        {
            return UpstreamAttemptKind.DeadlineExceeded;
        }

        if (error is ForwarderError.RequestCanceled or ForwarderError.RequestBodyCanceled
                or ForwarderError.RequestBodyClient or ForwarderError.ResponseBodyCanceled
                or ForwarderError.ResponseBodyClient or ForwarderError.UpgradeRequestCanceled)
        {
            return UpstreamAttemptKind.ClientSide;
        }

        if (FindException<OutboundBlockedException>(exception) is not null)
        {
            return UpstreamAttemptKind.Blocked;
        }

        if (error == ForwarderError.None)
        {
            return statusCode >= 500 ? UpstreamAttemptKind.ServerError : UpstreamAttemptKind.Success;
        }

        // Bağlantı zaman aşımında SocketsHttpHandler iç istisnası TimeoutException olan bir iptal fırlatır; YARP bunu
        // RequestTimedOut olarak bildirir. Bu yüzden bağlantı hatası zaman aşımından önce denetlenir.
        if (FindException<HttpRequestException>(exception, static e =>
                e.HttpRequestError is HttpRequestError.ConnectionError or HttpRequestError.NameResolutionError) is not null
            || FindException<TimeoutException>(exception) is not null)
        {
            return UpstreamAttemptKind.ConnectFailure;
        }

        return error == ForwarderError.RequestTimedOut
            ? UpstreamAttemptKind.Timeout
            : UpstreamAttemptKind.TransportFailure;
    }

    /// <summary>
    /// Sınıfı hedef durumu sonucuna çevirir: yanıt 500'ün altındaysa başarı; sunucu hatası, bağlantı hatası, zaman aşımı
    /// ve iletim hatası başarısızlık; Outbound Guard reddi, istemci tarafı ve dolmuş deadline sonuçsuzdur.
    /// </summary>
    public static TargetOutcome ToOutcome(UpstreamAttemptKind kind) => kind switch
    {
        UpstreamAttemptKind.Success => TargetOutcome.Success,
        UpstreamAttemptKind.ServerError or UpstreamAttemptKind.ConnectFailure or UpstreamAttemptKind.Timeout
            or UpstreamAttemptKind.TransportFailure => TargetOutcome.Failure,
        _ => TargetOutcome.None,
    };

    /// <summary>
    /// <see cref="ToOutcome(UpstreamAttemptKind)"/>'a devre kesicinin <c>failure_statuses</c>'ını (3G-5) uygular. Sınıf
    /// <see cref="UpstreamAttemptKind.ServerError"/>, <paramref name="failureStatuses"/> dolu, durum 500–599 aralığında ve
    /// kümede değilse sonuç <see cref="TargetOutcome.PassiveOnlyFailure"/>'dır: pasif sağlık için hata, devre için başarı.
    /// Diğer her durumda sonuç tek argümanlı biçimle aynıdır; 600 ve üstü durum daima hatadır. Ayırma yapmaz.
    /// </summary>
    /// <param name="kind">Denemenin sınıfı.</param>
    /// <param name="status">Alınan ya da atılan yanıtın durumu; yanıt yoksa kullanılmaz.</param>
    /// <param name="failureStatuses">Upstream'in <see cref="UpstreamRuntime.CircuitFailureStatuses"/>'ı.</param>
    public static TargetOutcome ToOutcome(UpstreamAttemptKind kind, int status, StatusCodeSet failureStatuses) =>
        kind == UpstreamAttemptKind.ServerError
        && !failureStatuses.IsEmpty
        && status is >= 500 and <= 599
        && !failureStatuses.Contains(status)
            ? TargetOutcome.PassiveOnlyFailure
            : ToOutcome(kind);

    /// <summary>
    /// İletim hatası hedefin sağlığı hakkında bilgi vermiyor mu; true ise deneme sonuçsuzdur. İki durum vardır: YARP isteği
    /// kuramadı ve hiç göndermedi (<see cref="ForwarderError.RequestCreation"/>) ya da backend 200–499 yanıtı verdi ve
    /// Gateway başlığı istemciye yazamadı (<see cref="ForwarderError.ResponseHeaders"/>). Yanıt başlığı sınırının aşımı
    /// ayrı denetlenir (<see cref="ExceedsResponseHeaderLimit"/>). Ayırma yapmaz.
    /// </summary>
    /// <param name="error">YARP'ın döndürdüğü hata.</param>
    /// <param name="acceptedStatus">Kabul edilen backend yanıtının durumu; yanıt kabul edilmediyse 0.</param>
    internal static bool IsTargetNeutral(ForwarderError error, int acceptedStatus) =>
        error == ForwarderError.RequestCreation
        || (error == ForwarderError.ResponseHeaders && acceptedStatus is >= 200 and <= 499);

    /// <summary>
    /// Backend yanıt verdi ama yanıt başlıkları (trailer dahil) HTTP istemcisinin sınırını
    /// (<see cref="SocketsHttpHandler.MaxResponseHeadersLength"/>, .NET varsayılanı) aştı mı. Aşımı istemci, backend'in
    /// yansıttığı bir istek başlığıyla üretebilir: deneme sonuçsuzdur ve yeniden denenmez. Yalnız iletim hatasında çağrılır.
    /// </summary>
    internal static bool ExceedsResponseHeaderLimit(Exception? exception) =>
        FindException<Exception>(exception, static e =>
            e is HttpRequestException { HttpRequestError: HttpRequestError.ConfigurationLimitExceeded }
            || IsHpackLimit(e)) is not null;

    // HTTP/2'de tek başına sınırı aşan başlığı HPACK çözücüsü reddeder ve HttpRequestError taşımayan bir iç tip fırlatır.
    // Bozuk HPACK verisi de aynı tiptir ve hedefin hatasıdır; ikisini yalnız ileti ayırır. İleti değişirse deneme yine
    // hedefin hatası sayılır.
    private static bool IsHpackLimit(Exception exception) =>
        string.Equals(exception.GetType().FullName, HpackExceptionName, StringComparison.Ordinal)
        && exception.Message.StartsWith(HpackLimitMessage, StringComparison.Ordinal);

    /// <summary>
    /// İstisna zincirinde <typeparamref name="T"/> tipindeki (ve varsa <paramref name="match"/>'e uyan) ilk istisnayı
    /// bulur. YARP istek gövdesi hatasını ikincil hatayla birlikte <see cref="AggregateException"/> içinde verebilir;
    /// tüm dallar aranır. Derinlik 16 ile sınırlıdır.
    /// </summary>
    internal static T? FindException<T>(Exception? exception, Func<T, bool>? match = null) where T : Exception =>
        Find(exception, match, 0);

    private static T? Find<T>(Exception? exception, Func<T, bool>? match, int depth) where T : Exception
    {
        for (; exception is not null && depth < MaxExceptionDepth; depth++)
        {
            if (exception is T found && (match is null || match(found)))
            {
                return found;
            }

            if (exception is AggregateException aggregate)
            {
                foreach (var inner in aggregate.InnerExceptions)
                {
                    if (Find(inner, match, depth + 1) is { } nested)
                    {
                        return nested;
                    }
                }

                return null;
            }

            exception = exception.InnerException;
        }

        return null;
    }
}
