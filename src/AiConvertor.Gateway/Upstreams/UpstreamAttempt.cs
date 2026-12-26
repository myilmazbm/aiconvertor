using System.Net.Sockets;
using AiConvertor.Core.Outbound;
using AiConvertor.Gateway.Forwarding;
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

    /// <summary>
    /// Outbound Guard bağlantıyı reddetti ya da istemci kimliği kullanılamadı (K-041 (g)); istek hedefe gitmemiştir ve
    /// hedefin sağlığı hakkında bilgi vermez.
    /// </summary>
    Blocked,

    /// <summary>İstemci gitti ya da istemcinin gövdesi hatalı; hedef suçlanmaz.</summary>
    ClientSide,

    /// <summary>İsteğin toplam süre sınırı (deadline) doldu; hedef suçlanmaz ve yeniden deneme yapılmaz.</summary>
    DeadlineExceeded,

    /// <summary>
    /// SSE gövdesinin hareketsizlik sınırı (<c>stream_idle_timeout_seconds</c>) doldu; hedef suçlanmaz ve yeniden deneme
    /// yapılmaz.
    /// </summary>
    StreamIdleTimeout,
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

    // HTTP istemcisinin iletisi (.NET 10.0.16'da ölçüldü; tr-TR kültüründe de İngilizcedir); bkz.
    // ExceedsRequestHeaderLimit.
    private const string RequestHeaderLimitMessage = "The HTTP request headers length exceeded the server limit of ";

    /// <summary>
    /// Denemeyi sınıflandırır. Sırayla: istemci iptali, dolmuş deadline, istemci tarafı iletim hatası, Outbound Guard
    /// reddi ya da kullanılamayan istemci kimliği, alınan yanıtın durumu, bağlantı hatası, zaman aşımı; kalan hatalar
    /// (düşen TLS el sıkışması dahil) <see cref="UpstreamAttemptKind.TransportFailure"/>'dır.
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

        if (FindException<OutboundBlockedException>(exception) is not null
            || FindException<OutboundClientIdentityException>(exception) is not null)
        {
            return UpstreamAttemptKind.Blocked;
        }

        if (error == ForwarderError.None)
        {
            return statusCode >= 500 ? UpstreamAttemptKind.ServerError : UpstreamAttemptKind.Success;
        }

        // Bağlantı zaman aşımında SocketsHttpHandler iç istisnası TimeoutException olan bir iptal fırlatır; YARP bunu
        // RequestTimedOut olarak bildirir. Bu yüzden bağlantı hatası zaman aşımından önce denetlenir.
        if (IsConnectFailure(exception))
        {
            return UpstreamAttemptKind.ConnectFailure;
        }

        return error == ForwarderError.RequestTimedOut
            ? UpstreamAttemptKind.Timeout
            : UpstreamAttemptKind.TransportFailure;
    }

    /// <summary>
    /// Bitmeden kesilen SSE kopyasının sınıfı ve iletim hatası (K-042 (j)). Sınıf istemci iptaline bakılmadan verilir:
    /// kopyalayıcı nedeni kendisi ayırt etmiştir.
    /// </summary>
    public static (UpstreamAttemptKind Kind, ForwarderError Error) FromStreamCopy(StreamingCopyResult result) =>
        result switch
        {
            StreamingCopyResult.IdleTimeout => (UpstreamAttemptKind.StreamIdleTimeout, ForwarderError.None),
            StreamingCopyResult.UpstreamFailure =>
                (UpstreamAttemptKind.TransportFailure, ForwarderError.ResponseBodyDestination),
            StreamingCopyResult.ClientAborted => (UpstreamAttemptKind.ClientSide, ForwarderError.ResponseBodyCanceled),
            _ => throw new ArgumentOutOfRangeException(nameof(result)),
        };

    /// <summary>
    /// Sınıfı hedef durumu sonucuna çevirir: yanıt 500'ün altındaysa başarı; sunucu hatası, bağlantı hatası, zaman aşımı
    /// ve iletim hatası başarısızlık; Outbound Guard reddi, kullanılamayan istemci kimliği, istemci tarafı, dolmuş
    /// deadline ve dolmuş SSE sınırı sonuçsuzdur.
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
    /// İletim hatası hedefin sağlığı hakkında bilgi vermiyor mu; true ise deneme sonuçsuzdur. Başlık sınırlarının aşımı
    /// ayrı denetlenir (<see cref="ExceedsResponseHeaderLimit"/>, <see cref="ExceedsRequestHeaderLimit"/>). Ayırma yapmaz.
    /// Durumlar:
    /// <list type="bullet">
    /// <item>YARP isteği kuramadı ve hiç göndermedi (<see cref="ForwarderError.RequestCreation"/>).</item>
    /// <item>Backend 200–499 yanıtı verdi ve Gateway başlığı istemciye yazamadı
    /// (<see cref="ForwarderError.ResponseHeaders"/>).</item>
    /// <item>Backend istek gövdesini okumadan 200–499 yanıtını tam verdi (<see cref="IsAnsweredUpload"/>).</item>
    /// <item>HTTP/1.1 bağlantısı istek gövdesi yazılırken yanıtsız koptu. Kopma erken yanıtı siler ve yanıtsız kopmadan
    /// ayrılamaz. Kopmayı yanıt okuması gördüyse (<see cref="ForwarderError.Request"/>) yalnız büyük gövde sonuçsuzdur.</item>
    /// </list>
    /// </summary>
    /// <param name="error">YARP'ın döndürdüğü hata.</param>
    /// <param name="acceptedStatus">Kabul edilen backend yanıtının durumu; yanıt kabul edilmediyse 0.</param>
    /// <param name="exception">YARP'ın hata özelliğindeki istisna; yoksa null.</param>
    /// <param name="largeBody">İstek gövdesi soket tamponuna sığmayabilir (<see cref="UpstreamForwarder.HasLargeBody"/>).</param>
    internal static bool IsTargetNeutral(ForwarderError error, int acceptedStatus, Exception? exception,
        bool largeBody) => error switch
        {
            ForwarderError.RequestCreation => true,
            ForwarderError.ResponseHeaders => acceptedStatus is >= 200 and <= 499,
            ForwarderError.RequestBodyDestination => acceptedStatus == 0
                ? IsHttp1Reset(exception)
                : IsAnsweredUpload(error, acceptedStatus, exception),
            // Düşen TLS el sıkışması SecureConnectionError taşır ve hedefin hatası kalır.
            ForwarderError.Request => acceptedStatus == 0 && largeBody
                && FindException<HttpRequestException>(exception) is { HttpRequestError: HttpRequestError.Unknown }
                && IsHttp1Reset(exception),
            _ => false,
        };

    /// <summary>
    /// Backend istek gövdesini sonuna kadar almadan 200–499 yanıtını tam verdi mi (ör. HTTP/2'de erken 404 ya da 413).
    /// Yanıt geçerlidir: olduğu gibi istemciye bırakılır, yeniden denenmez ve hedefi suçlamaz. YARP yanıt gövdesini
    /// eksiksiz yazdıysa yalnız istek gövdesinin hatasını bildirir; yanıt gövdesi de koptuysa iki hatayı
    /// <see cref="AggregateException"/> içinde verir ve yanıt yarımdır.
    /// </summary>
    internal static bool IsAnsweredUpload(ForwarderError error, int acceptedStatus, Exception? exception) =>
        error == ForwarderError.RequestBodyDestination
        && acceptedStatus is >= 200 and <= 499
        && exception is not AggregateException;

    // Kurulmuş HTTP/1.1 bağlantısı soket hatasıyla koptu mu (.NET 10.0.16'da ölçüldü): ilk IOException'ın doğrudan iç
    // istisnası SocketException'dır. HTTP/2'nin kopması iki iç içe IOException verir; akış sıfırlaması ve düzgün kapanış
    // SocketException taşımaz. İptal, süresi dolan (asılı) hedeftir ve onun hatasıdır.
    private static bool IsHttp1Reset(Exception? exception) =>
        !IsConnectFailure(exception)
        && FindException<OperationCanceledException>(exception) is null
        && FindException<IOException>(exception) is { InnerException: SocketException };

    private static bool IsConnectFailure(Exception? exception) =>
        FindException<HttpRequestException>(exception, static e =>
            e.HttpRequestError is HttpRequestError.ConnectionError or HttpRequestError.NameResolutionError) is not null
        || FindException<TimeoutException>(exception) is not null;

    /// <summary>
    /// Deneme TLS bağlantısı kurulamadığı için mi düştü: istemci kimliği kullanılamadı ya da el sıkışma tamamlanmadı.
    /// İstemci sertifikası sunan upstream'de bu hata <c>ERR-304</c>'tür (K-041 (g)).
    /// </summary>
    internal static bool IsTlsFailure(Exception? exception) =>
        FindException<OutboundClientIdentityException>(exception) is not null
        || FindException<HttpRequestException>(exception, static e =>
            e.HttpRequestError == HttpRequestError.SecureConnectionError) is not null;

    /// <summary>
    /// Backend yanıt verdi ama yanıt başlıkları (trailer dahil) HTTP istemcisinin sınırını
    /// (<see cref="SocketsHttpHandler.MaxResponseHeadersLength"/>, .NET varsayılanı) aştı mı. Aşımı istemci, backend'in
    /// yansıttığı bir istek başlığıyla üretebilir: deneme sonuçsuzdur ve yeniden denenmez. Yalnız iletim hatasında çağrılır.
    /// </summary>
    internal static bool ExceedsResponseHeaderLimit(Exception? exception) =>
        FindException<Exception>(exception, static e =>
            e is HttpRequestException { HttpRequestError: HttpRequestError.ConfigurationLimitExceeded }
            || IsHpackLimit(e)) is not null;

    /// <summary>
    /// HTTP istemcisi isteği, başlıkları HTTP/2 hedefin duyurduğu sınırı (<c>SETTINGS_MAX_HEADER_LIST_SIZE</c>) aştığı için
    /// göndermeden reddetti mi. .NET bu duruma ayrı bir <see cref="HttpRequestError"/> vermez; onu yalnız ileti ayırır.
    /// İleti değişirse deneme yine hedefin hatası sayılır. Sınırı sıradan isteği bile kabul etmeyen hedef de bu hatayı
    /// verir; çağıran isteğin boyutuna ayrıca bakar.
    /// </summary>
    internal static bool ExceedsRequestHeaderLimit(ForwarderError error, Exception? exception) =>
        error == ForwarderError.Request
        && exception is HttpRequestException { HttpRequestError: HttpRequestError.Unknown, InnerException: null }
        && exception.Message.StartsWith(RequestHeaderLimitMessage, StringComparison.Ordinal);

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
