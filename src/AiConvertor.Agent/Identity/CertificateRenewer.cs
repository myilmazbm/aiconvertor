using System.Security.Cryptography;
using AiConvertor.Agent.Channel;
using AiConvertor.Agent.State;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Security;
using AiConvertor.Core.Sync;

namespace AiConvertor.Agent.Identity;

/// <summary>
/// Worker sertifikasının yenilenmesi (MR-15; docs/senkron-protokolu.md "Ajan: kayıt ve yenileme"). Sertifika ömrünün
/// yarısında (TimeProvider zamanlayıcısı) yeni bir anahtar ve CSR ile <c>renew</c> çağrılır. Her deneme kendi kanalını
/// kurar ve bırakır; kanal denemenin başındaki güncel sertifikayı sunar (K-030). Başarıda kimlik şifreli saklanır, güncel
/// sertifika değişir ve çağıran trafik dönemini yeni sertifikalı kanalla yeniden kurar. Hata alarm üretir (olay ve sayaç)
/// ve 30 sn'den başlayıp 15 dk'da tavan yapan geri çekilmeyle yeniden denenir. Bitiş anı geçince yenileme süresi dolmuş
/// sertifikayla <see cref="SyncProtocol.RenewGracePeriod"/> boyunca sürer (grace renew, K-023 eki); karar yerel saatledir.
/// </summary>
internal sealed class CertificateRenewer
{
    /// <summary>Kimliğin sertifikası ya da CA'sı yüklenemedi; istek gönderilmez.</summary>
    internal const string IdentityUnreadable = "identity_unreadable";

    internal static readonly TimeSpan InitialRetryDelay = TimeSpan.FromSeconds(30);
    internal static readonly TimeSpan MaxRetryDelay = TimeSpan.FromMinutes(15);

    // Task.Delay ~49 günden uzun beklemeyi reddeder; uzun bekleme adımlara bölünür.
    private static readonly TimeSpan MaxWaitStep = TimeSpan.FromDays(1);

    private readonly Func<ControlPlaneChannel>? _channelFactory;
    private readonly AgentStateStore _store;
    private readonly WorkerCredentials _credentials;
    private readonly AgentEvents _events;
    private readonly AgentMetrics _metrics;
    private readonly TimeProvider _timeProvider;
    private readonly Lock _stepLock;
    private readonly Func<CancellationToken, Task>? _beforeStep;

    /// <param name="channelFactory">
    /// Yenileme kanalının fabrikası: kimliğin CA'sına sabitlenmiş, o anki güncel sertifikayı ömrü boyunca sunan yeni bir
    /// kanal kurar. Her deneme fabrikayı bir kez çağırır ve kanalı deneme bitince bırakır; grace'te güncel sertifika süresi
    /// dolmuş sertifikadır. CA okunamadıysa null: deneme istek göndermeden <see cref="IdentityUnreadable"/> ile biter.
    /// </param>
    /// <param name="stepLock">
    /// Başarılı yenilemenin adımlarının (güncel sertifikanın ve kimliğin yayımı, trafiğin yeniden kurulması) kilidi;
    /// çağıranın süre dolumu kararı ve dönem başlangıcı aynı kilidi alır (T-M6c-08). Null ise yenileyicinin kendi kilidi.
    /// </param>
    /// <param name="beforeStep">İç kanca: adımlardan hemen önce beklenir (yarış testi). Üretimde null'dır.</param>
    internal CertificateRenewer(
        Func<ControlPlaneChannel>? channelFactory, AgentStateStore store, WorkerCredentials credentials,
        AgentEvents events, AgentMetrics metrics, TimeProvider timeProvider, Lock? stepLock = null,
        Func<CancellationToken, Task>? beforeStep = null)
    {
        _channelFactory = channelFactory;
        _store = store;
        _credentials = credentials;
        _events = events;
        _metrics = metrics;
        _timeProvider = timeProvider;
        _stepLock = stepLock ?? new Lock();
        _beforeStep = beforeStep;
    }

    /// <summary>
    /// Yenileme döngüsü. 403 <c>worker_unknown</c>'da <see cref="RenewalStop.Revoked"/>; 401
    /// <c>client_certificate_expired</c>'da ya da yerel saatte grace bitince (<c>NotAfter + </c>
    /// <see cref="SyncProtocol.RenewGracePeriod"/>) <see cref="RenewalStop.Expired"/> döndürür. Başka biçimde bitmez; her
    /// yenilemede <paramref name="renewed"/> yeni kimlikle, olaydan önce çağrılır.
    /// </summary>
    /// <remarks>
    /// Bitiş anı geçince grace başlar: <paramref name="graceStarted"/> bir kez çağrılır (çağıran senkron, rapor ve sayaç
    /// döngülerini durdurur), geri çekilme baştan sayılır ve yenileme süresi dolmuş sertifikayla hemen denenir. Her
    /// başarılı yenilemede <see cref="AgentEvents.CertificateRenewed"/>'dan önce, kurucudaki kilit altında art arda güncel
    /// sertifika yenisi olur (<see cref="WorkerCredentials.Update"/>), <paramref name="renewed"/> ve
    /// <paramref name="resume"/> çağrılır (çağıran trafik dönemini yeni sertifikalı kanalla yeniden kurar). Üçü tek
    /// adımdır: aynı kilidi alan okuyucu güncel sertifikayı ve kimliği birbirine uygun görür. Hata alarmı ve geri çekilme
    /// grace'te de aynıdır; taşıma hatası alt nedeniyle bildirilir (K-035).
    /// </remarks>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal async Task<RenewalStop> RunAsync(
        AgentIdentity identity, Action<AgentIdentity> renewed, Action graceStarted, Action resume,
        CancellationToken cancellationToken)
    {
        var failures = 0;
        var due = RenewalTime(identity);
        var grace = false;
        while (true)
        {
            var now = _timeProvider.GetUtcNow();
            var expired = now >= identity.NotAfter;
            if (expired && now - identity.NotAfter >= SyncProtocol.RenewGracePeriod)
            {
                return RenewalStop.Expired;
            }

            if (expired && !grace)
            {
                grace = true;
                failures = 0;
                due = now;
                graceStarted();
            }

            // Bekleme bitiş anını, grace'te grace'in sonunu aşmaz. Süreler fark olarak hesaplanır: NotAfter'a 7 gün eklemek
            // bozuk bir kimlikte taşabilirdi.
            var limit = expired ? SyncProtocol.RenewGracePeriod - (now - identity.NotAfter) : identity.NotAfter - now;
            var wait = due - now < limit ? due - now : limit;
            if (wait > TimeSpan.Zero)
            {
                await Task.Delay(WholeMilliseconds(wait < MaxWaitStep ? wait : MaxWaitStep), _timeProvider,
                    cancellationToken).ConfigureAwait(false);
                continue;
            }

            var result = await RenewOnceAsync(identity, cancellationToken).ConfigureAwait(false);
            switch (result.Stop)
            {
                case { } stop:
                    return stop;
                case null when result.Identity is { } next:
                    if (_beforeStep is { } hook)
                    {
                        await hook(cancellationToken).ConfigureAwait(false);
                    }

                    identity = next;
                    failures = 0;
                    due = RenewalTime(next);
                    grace = false;

                    // Olaydan önce: olayı gören, yeniden kurulmuş trafiği görür; olay alıcısının hatası (döngü hatası)
                    // trafiği kapalı bırakmaz. Grace dışında da çağrılır: dönemin kanalı eski sertifikayı sunar (K-030) ve
                    // bitiş anından önce gönderilip sonra yanıtlanan yenileme sürerken dönem CP'nin süre dolumu yanıtıyla
                    // durmuş olabilir. Adımlar tek kilittedir: çağıranın süre dolumu kararı (eski kimliği okuyup dönemi
                    // durdurma) araya girip yeniden kurmayı kaybettiremez; dönem başlangıcı sertifikayı ve kimliği yarım
                    // güncellenmiş görmez.
                    lock (_stepLock)
                    {
                        _credentials.Update(next);
                        renewed(next);
                        resume();
                    }

                    _events.CertificateRenewed(next.NotAfter);
                    break;
                default:
                    // Taşıma hatası secret taşımayan alt nedeniyle görünür (K-035); kod "transport" kalır. Öteki hatalar
                    // alt nedensizdir. Sayaç olaydan önce artar: olayı gören sayacı da görür ve olay alıcısının hatası
                    // (döngü hatası) alarmı düşürmez.
                    if (result.Reason is { } reason)
                    {
                        _metrics.RenewalFailed(reason);
                        _events.CertificateRenewalFailed(result.Code!, reason);
                    }
                    else
                    {
                        _metrics.RenewalFailed();
                        _events.CertificateRenewalFailed(result.Code!);
                    }

                    failures++;
                    due = _timeProvider.GetUtcNow() + ControlPlaneChannel.Backoff(failures, InitialRetryDelay, MaxRetryDelay);
                    break;
            }
        }
    }

    // Task.Delay süreyi tam milisaniyeye keser: 1 ms'den kısa bekleme hemen biter ve döngü saat ilerlemeden döner (sahte
    // saatte sonsuza dek). Süre yukarı yuvarlanır; bekleme bittiğinde hedef an geçmiştir.
    internal static TimeSpan WholeMilliseconds(TimeSpan wait) => TimeSpan.FromTicks(
        (wait.Ticks + TimeSpan.TicksPerMillisecond - 1) / TimeSpan.TicksPerMillisecond * TimeSpan.TicksPerMillisecond);

    /// <summary>
    /// Tek yenileme denemesi; iptal dışında istisna fırlatmaz. Kanalı fabrikadan kurar ve yanıt okununca bırakır. Başarıda
    /// yeni kimliği saklar ve döndürür; güncel sertifikayı değiştirmez (<see cref="RunAsync"/>'in kilitli adımı değiştirir).
    /// </summary>
    internal async Task<RenewalResult> RenewOnceAsync(AgentIdentity identity, CancellationToken cancellationToken)
    {
        if (_channelFactory is null || _credentials.Current is null)
        {
            return RenewalResult.Failed(IdentityUnreadable);
        }

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new RenewRequest
        {
            CsrPem = EnrollmentClient.CreateCsr(key),
            MaxSchemaVersion = SnapshotSerializer.CurrentSchemaVersion,
        };

        // Kanal denemeye aittir (pM-10): her deneme yeni bir bağlantıyla o anki sertifikayı sunar; sertifika kanala
        // bağlıdır ve kanal değiştirme kodu yoktur. Kanalın sertifikası ForHandshake kopyasıdır ve kanal bırakılınca dispose
        // edilmez (pM-2): uçuştaki bağlantı kurulumu kanaldan uzun yaşayabilir.
        ChannelResponse<RenewResponse> response;
        using (var channel = _channelFactory())
        {
            try
            {
                response = await channel.PostAsync(SyncProtocol.RenewPath, request,
                    SyncJsonContext.Default.RenewRequest, SyncJsonContext.Client.RenewResponse, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception ex) when (ControlPlaneChannel.IsTransport(ex, cancellationToken))
            {
                return new RenewalResult(null, null, ControlPlaneChannel.Transport, TransportFailures.Classify(ex));
            }
        }

        if (response.Value is not { } renewed)
        {
            // Kesin iptal yalnız 403 worker_unknown'dır; diğer 401'ler (ör. sertifika sunulmadı) geçici sayılır.
            return (response.StatusCode, response.ErrorCode) switch
            {
                (403, SyncErrorCodes.WorkerUnknown) => new RenewalResult(null, RenewalStop.Revoked, null),
                (401, SyncErrorCodes.ClientCertificateExpired) => new RenewalResult(null, RenewalStop.Expired, null),
                _ => RenewalResult.Failed(ControlPlaneChannel.StatusFailure(response.StatusCode, response.ErrorCode!).Code),
            };
        }

        using var ca = Pem.TryLoadSingleCertificate(identity.CaCertificatePem, out var loaded) ? loaded : null;
        using var certificate = ca is null
            ? null
            : EnrollmentClient.ValidateIssued(renewed.CertificatePem, ca, identity.Environment, identity.WorkerId, key,
                _timeProvider.GetUtcNow());
        if (certificate is null)
        {
            return RenewalResult.Failed(ControlPlaneChannel.ResponseInvalid);
        }

        var next = identity.WithCertificate(
            key.ExportPkcs8PrivateKey(), certificate.ExportCertificatePem(), EnrollmentClient.NotAfter(certificate));
        try
        {
            _store.WriteIdentity(next);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or MasterKeyException
                                       or ArgumentException)
        {
            // Saklanamayan sertifikaya geçilmez; eski sertifikayla yeniden denenir (CP önceki seriyi kabul eder).
            return RenewalResult.Failed(EnrollmentClient.StateWriteFailed);
        }

        return new RenewalResult(next, null, null);
    }

    /// <summary>
    /// Yenileme anı: <c>NotBefore + (NotAfter − NotBefore) / 2</c>. Başlangıç sertifikadan okunur; sertifika
    /// okunamazsa <c>NotAfter − 24 sa</c> varsayılır.
    /// </summary>
    internal static DateTimeOffset RenewalTime(AgentIdentity identity)
    {
        using var certificate = Pem.TryLoadSingleCertificate(identity.CertificatePem, out var loaded) ? loaded : null;
        var notBefore = certificate is null
            ? identity.NotAfter - SyncProtocol.WorkerCertificateLifetime
            : new DateTimeOffset(certificate.NotBefore.ToUniversalTime(), TimeSpan.Zero);
        return RenewalTime(notBefore, identity.NotAfter);
    }

    /// <summary>Ömrün yarısı.</summary>
    internal static DateTimeOffset RenewalTime(DateTimeOffset notBefore, DateTimeOffset notAfter) =>
        notBefore + ((notAfter - notBefore) / 2);
}

/// <summary>Yenileme döngüsünün bitiş nedeni.</summary>
internal enum RenewalStop
{
    /// <summary>403 <c>worker_unknown</c>: Worker iptal edilmiş.</summary>
    Revoked,

    /// <summary>
    /// Sertifikanın süresi doldu: 401 <c>client_certificate_expired</c> ya da yenilemede yerel saatte grace'in sonu.
    /// </summary>
    Expired,
}

/// <summary>
/// Tek yenileme denemesinin sonucu: yeni kimlik, durma nedeni ya da hata kodu; taşıma hatasında <see cref="Reason"/> alt
/// nedendir (<see cref="TransportFailures"/>).
/// </summary>
internal readonly record struct RenewalResult(AgentIdentity? Identity, RenewalStop? Stop, string? Code, string? Reason = null)
{
    internal static RenewalResult Failed(string code) => new(null, null, code);
}
