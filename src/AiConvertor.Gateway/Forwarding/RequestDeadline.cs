using AiConvertor.Gateway.Snapshots;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// İsteğin toplam süre sınırı (FR-2.6, <c>deadline_seconds</c>): istek aşaması politikalarını, denemelerin başlamasını,
/// gecikmeleri ve yanıt başlıklarının beklenmesini kapsar. Akışlı istek gövdesi backend'e aktarılmaya başlayınca ya da son
/// yanıt kabul edilince <see cref="Disarm"/> ile kapatılır; gövde aktarımı ve yanıt gövdesi akışı sınıra tabi olmaz.
/// <see cref="Token"/> istemci iptaline ya da süre dolmasına bağlıdır. Kurallar: docs/snapshot-bicimi.md → "Deadline".
/// İstek başına bir örnektir; istek sonunda dispose edilir.
/// </summary>
internal sealed class RequestDeadline : IDisposable
{
    private readonly CancellationTokenSource _source;
    private readonly CancellationToken _requestAborted;
    private readonly CancellationTokenRegistration _abortRegistration;

    private RequestDeadline(TimeSpan duration, TimeProvider timeProvider, CancellationToken requestAborted)
    {
        ExpiresAt = timeProvider.GetUtcNow() + duration;
        _requestAborted = requestAborted;

        // Bağlı kaynak (CreateLinkedTokenSource) sistem saatine bağlanırdı; zamanlayıcı DI'daki saatle kurulur ve istemci
        // iptali kayıtla aktarılır.
        _source = new CancellationTokenSource(duration, timeProvider);
        Token = _source.Token;
        _abortRegistration = requestAborted.UnsafeRegister(
            static state => ((CancellationTokenSource)state!).Cancel(), _source);
    }

    /// <summary>İstemci iptalinde ya da süre dolunca iptal edilir.</summary>
    public CancellationToken Token { get; }

    /// <summary>Sürenin dolduğu an; <see cref="Disarm"/>'dan etkilenmez.</summary>
    public DateTimeOffset ExpiresAt { get; }

    /// <summary>Süre doldu ve istemci iptali yok; istemci iptali süre dolmasından önce gelir.</summary>
    public bool IsExpired => _source.IsCancellationRequested && !_requestAborted.IsCancellationRequested;

    /// <summary>
    /// Rota zamanlayıcı gerektirmiyorsa (<see cref="CompiledRoute.NeedsDeadlineTimer"/> false) null döner ve ayırma yapmaz.
    /// Bu yolda gövdesiz istekte yanıt beklemesi <c>timeout_seconds</c> ile sınırlıdır ve deadline'ı (≥ timeout) aşamaz;
    /// akışlı gövde her yolda deadline dışındadır. Aksi halde zamanlayıcıyı şimdi başlatır.
    /// </summary>
    public static RequestDeadline? Start(CompiledRoute route, TimeProvider timeProvider,
        CancellationToken requestAborted)
    {
        ArgumentNullException.ThrowIfNull(route);
        ArgumentNullException.ThrowIfNull(timeProvider);
        return route.NeedsDeadlineTimer ? new RequestDeadline(route.Deadline, timeProvider, requestAborted) : null;
    }

    /// <summary>
    /// Zamanlayıcıyı durdurur: aktarılan istek gövdesi ve kabul edilen yanıtın gövde akışı kesilmez; hareketsizlik sınırı
    /// <c>timeout_seconds</c> olarak kalır. İdempotenttir. Süre dolmuşsa ya da örnek dispose edilmişse etkisizdir ve
    /// istisna fırlatmaz.
    /// </summary>
    public void Disarm()
    {
        try
        {
            _source.CancelAfter(Timeout.InfiniteTimeSpan);
        }
        catch (ObjectDisposedException)
        {
            // Gövde kopyası YARP'ın başka bir thread'inde okunur ve ilk okuma istek sonundaki dispose'la yarışabilir;
            // bitmiş istekte durdurulacak zamanlayıcı yoktur.
        }
    }

    public void Dispose()
    {
        // Kayıt önce bırakılır: süren bir iptal geri çağrısı dispose edilmiş kaynağa dokunmaz.
        _abortRegistration.Dispose();
        _source.Dispose();
    }
}
