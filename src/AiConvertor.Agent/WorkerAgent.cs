using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography.X509Certificates;
using AiConvertor.Agent.Channel;
using AiConvertor.Agent.Identity;
using AiConvertor.Agent.State;
using AiConvertor.Agent.Sync;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Outbound;
using AiConvertor.Core.Security;
using AiConvertor.Core.Sync;

namespace AiConvertor.Agent;

/// <summary>
/// Worker tarafı ajan (MR-14, K-013): yerel durumu yükler, açılış karar tablosunu uygular (kayıt ya da yeniden kayıt),
/// ortamı kimliğinkiyle eşleşen yerel snapshot'ı kontrol düzlemine ihtiyaç duymadan etkinleştirir (MR-2, MR-4),
/// sertifikayı ömrünün yarısında yeniler (MR-15), süresi en çok 7 gün önce dolmuş sertifikayı grace renew ile kurtarır
/// (K-023 eki), revizyonları senkronla alıp uygular ve raporlar (MR-14). Sayaç
/// alışverişi portu verildiyse sayaçları ayrı bir turla birleştirir (MR-3, K-024). Kimlik kümesi portu verildiyse
/// ortamın kimlik kümesini senkronla alır, yerelde şifreli saklar ve açılışta CP'ye ihtiyaç duymadan etkinleştirir
/// (FR-10.11, MR-2). Trafik logu portu verildiyse kayıtları toplu olarak kontrol düzlemine gönderir (FR-11.1, K-036 (b));
/// izleme portu verildiyse izleme komutunu Gateway'e aktarır (K-036 (e)). Kontrol düzlemine her çağrı Outbound Guard'ın
/// bileşen kanalından geçer (docs/senkron-protokolu.md "Ajan: yapılandırma ve yerel durum", "Ajan: kayıt ve yenileme",
/// "Ajan: senkron döngüsü", "Ajan: kimlik kümesi", "Ajan: log gönderimi", "Ajan: izleme komutu").
/// </summary>
public sealed class WorkerAgent : IAsyncDisposable
{
    internal const string UnknownRejectCode = "unknown";

    // Oturum döngülerinin adları: SessionLoopFaulted'ın argümanı ve aiconvertor.agent.loops.faulted'ın loop etiketi.
    internal const string RenewalLoop = "renewal";
    internal const string SyncLoop = "sync";
    internal const string ReportLoop = "report";
    internal const string CountersLoop = "counters";
    internal const string LogsLoop = "logs";

    private readonly AgentOptions _options;
    private readonly ISnapshotActivator _activator;
    private readonly TimeProvider _timeProvider;
    private readonly AgentEvents _events;
    private readonly AgentStateStore _store;
    private readonly OutboundGuard _guard;
    private readonly AgentMetrics _metrics;

    // Senkron göstergesinin ve bağlantı olaylarının tek kilidi; oturum boyunca tektir ve her dönemin senkron istemcisine
    // verilir. Dönemi durduran her yol (oturumun durdurulması, duraklatma, dönem ve oturum sonu) bunun üzerinden geçer.
    private readonly SyncConnectionState _connection;
    private readonly ICounterExchange? _counterExchange;
    private readonly IIdentityActivator? _identityActivator;
    private readonly ITracingControl? _tracingControl;
    private readonly LogSender? _logSender;
    private readonly OutboundHandlerOptions _channelOptions;
    private readonly WorkerCredentials _credentials;

    // Yenileyicinin adımları (güncel sertifikanın ve kimliğin yayımı, trafiğin yeniden kurulması), trafik döngüsünün süre
    // dolumu kararı (kimliği okuma, dönemi durdurma) ve dönem başlangıcı (dönemin sertifikasını ve PEM'ini okuma) bu kilitte
    // birleşir (T-M6c-08, K-030).
    private readonly Lock _renewalStepLock = new();
    private AgentIdentity? _identity;
    private AppliedState? _applied;
    private IdentitySetIdentity? _identitySet;
    private CancellationTokenSource? _session;
    private int _stopped;
    private int _disposed;

    /// <param name="options">Agent ayarları.</param>
    /// <param name="activator">Snapshot etkinleştirme portu (Gateway uygular).</param>
    /// <param name="dnsResolver">Bileşen kanalının ad çözücüsü.</param>
    /// <param name="timeProvider">Saat; testlerde FakeTimeProvider.</param>
    /// <param name="events">Olayların Host'taki karşılığı.</param>
    /// <param name="ports">
    /// İsteğe bağlı portlar (metrik fabrikası, sayaç alışverişi, kimlik kümesi, trafik logu, izleme); null ise
    /// <see cref="WorkerAgentPorts.None"/>. Verilmeyen portun işi yapılmaz (<see cref="WorkerAgentPorts"/>).
    /// </param>
    /// <param name="channelOptions">
    /// Bileşen kanalının (kayıttaki CA çekimi, kayıt ve oturum kanalı) handler seçenekleri (K-029); null ise
    /// <see cref="AgentChannelOptions.Default"/>. Kurulumda denetlenir.
    /// </param>
    /// <exception cref="ArgumentNullException">Zorunlu bir argüman ya da <c>channelOptions.Handler</c> null.</exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// <c>channelOptions.Handler</c>'ın bir seçeneği izinli aralığın dışında, yönlendirme sayısı 0 değil ya da bileşen
    /// kanalının izin listesi dışında bir seçenek (ör. güven paketi, <c>Truststore</c>) verilmiş.
    /// </exception>
    public WorkerAgent(
        AgentOptions options,
        ISnapshotActivator activator,
        IDnsResolver dnsResolver,
        TimeProvider timeProvider,
        AgentEvents events,
        WorkerAgentPorts? ports = null,
        AgentChannelOptions? channelOptions = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(activator);
        ArgumentNullException.ThrowIfNull(dnsResolver);
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentNullException.ThrowIfNull(events);
        _channelOptions = ValidateChannelOptions(channelOptions);
        ports ??= WorkerAgentPorts.None;

        _options = options;
        _activator = activator;
        _timeProvider = timeProvider;
        _credentials = new WorkerCredentials(timeProvider);
        _events = events;
        _counterExchange = ports.CounterExchange;
        _identityActivator = ports.IdentityActivator;
        _tracingControl = ports.TracingControl;
        _store = new AgentStateStore(options.DataDirectory);

        // Agent'ın kendi kuralı yoktur (boş listeler); daima engelli adresler bu kanalda da engellidir (K-012).
        _guard = new OutboundGuard(() => OutboundRules.Empty, dnsResolver);
        _metrics = new AgentMetrics(ports.MeterFactory, timeProvider, () => Identity?.NotAfter);
        _connection = new SyncConnectionState(_metrics, events);

        // Gönderici oturum boyunca tektir: uçuştaki batch döngü yeniden başlatmasında ve yeni trafik döneminde korunur.
        _logSender = ports.LogSource is { } logSource ? new LogSender(logSource, _metrics, timeProvider) : null;
    }

    /// <summary>Veri dizini.</summary>
    internal AgentStateStore Store => _store;

    /// <summary>Bileşen kanalının etkin handler seçenekleri (K-029).</summary>
    internal OutboundHandlerOptions ChannelOptions => _channelOptions;

    /// <summary>Güncel kimlik (açılışta okunan, kayıtla ya da yenilemeyle gelen); yoksa ya da okunamadıysa null.</summary>
    internal AgentIdentity? Identity => Volatile.Read(ref _identity);

    /// <summary>Metrikler; testler dinleyiciyi <see cref="AgentMetrics.Meter"/>'a göre süzer.</summary>
    internal AgentMetrics Metrics => _metrics;

    /// <summary>Güncel istemci sertifikası.</summary>
    internal WorkerCredentials Credentials => _credentials;

    /// <summary>
    /// Son etkinleştirilen (ortam, revizyon) çifti; yerel ya da senkron kaynaklı olabilir, etkinleştirme yoksa null.
    /// Kimliğin ortamıyla aynı değilse senkron <c>since</c> ve rapor için kullanılmaz.
    /// </summary>
    internal AppliedState? Applied => Volatile.Read(ref _applied);

    /// <summary>
    /// Son etkinleştirilen kimlik kümesinin (ortam, nesil) çifti; yerel ya da senkron kaynaklı olabilir, yoksa null.
    /// Kimliğin ortamıyla aynı değilse <c>identity_since</c> ve rapor için kullanılmaz.
    /// </summary>
    internal IdentitySetIdentity? AppliedIdentitySet => Volatile.Read(ref _identitySet);

    /// <summary>Log göndericisi; kaynak verilmediyse null. Testler geri çekilme örneğini buradan sabitler.</summary>
    internal LogSender? LogSender => _logSender;

    /// <summary>
    /// İç kanca (T-M6c-08 yarış testi): başarılı yenilemenin adımlarından (güncel sertifikanın ve kimliğin yayımı, trafik
    /// döneminin yeniden kurulması) hemen önce, kilit dışında beklenir. Her yenilemede güncel değeri okunur. Üretimde
    /// null'dır.
    /// </summary>
    internal Func<CancellationToken, Task>? BeforeRenewalStep { get; set; }

    /// <summary>
    /// Agent'ı çalıştırır: yerel durumu yükler ve açılış karar tablosunu uygular. Geçerli kimlik (süresi dolmamış, iptal
    /// edilmemiş) varsa token yok sayılır, (port verildiyse) yerel kimlik kümesi ve yerel snapshot etkinleştirilir;
    /// yenileme, senkron, rapor ve (port verildiyse) sayaç döngüleri başlar. Kimliğin süresi en çok 7 gün önce dolmuşsa,
    /// Worker iptal edilmemişse ve kimliktekinden farklı id'li token yoksa aynı yerel etkinleştirme yapılır; senkron, rapor
    /// ve sayaç döngüleri grace renew başarılı olunca başlar (K-023 eki).
    /// Kimlik geçerli değilse ve kimliktekinden farklı id'li token varsa yeniden kayıt yapılır; kayıt bitene dek yerel
    /// snapshot etkinleştirilmez, başarıda silinir (MR-4). Diğer durumlarda <see cref="AgentEvents.EnrollmentRequired"/>
    /// üretilir ve yerel snapshot'la trafik sürer (MR-1, MR-2). İptal dışında istisna fırlatmaz; iptalde döngülerin hepsi
    /// durur ve görev yalnız iptal istisnasıyla biter. Sorunlar <see cref="AgentEvents"/> ile bildirilir.
    /// </summary>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    public async Task RunAsync(CancellationToken cancellationToken)
    {
        // İlk await'ten önce, senkron çalışır: kayıt gerekmiyorsa dönen görev elde edildiğinde son revizyon zaten
        // etkindir (MR-2).
        if (await OpenAsync(cancellationToken).ConfigureAwait(false) is { } identity)
        {
            await RunSessionAsync(identity, cancellationToken).ConfigureAwait(false);
        }

        // Kayıt yapılamadığında, iptal ya da süre dolumundan sonra trafik etkin revizyonla sürer (MR-1).
        await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
    }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _store.Dispose();
            _metrics.Dispose();
            _credentials.Dispose();
        }

        return ValueTask.CompletedTask;
    }

    /// <summary>
    /// İptal yolu (yenileme ve senkron ortak kullanır): kimlik <c>revoked_at = now</c> ile yeniden yazılır,
    /// <see cref="AgentEvents.WorkerRevoked"/> bir kez üretilir ve yenileme ile senkron durur. Etkin revizyon korunur;
    /// trafik sürer (MR-1). Sonraki açılışta kimlik geçerli sayılmaz.
    /// </summary>
    internal void Revoke()
    {
        if (Interlocked.Exchange(ref _stopped, 1) != 0)
        {
            return;
        }

        if (Identity is { RevokedAt: null } identity)
        {
            var now = _timeProvider.GetUtcNow();
            try
            {
                identity = _store.MarkRevoked(identity, now);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or MasterKeyException)
            {
                // İşaret yazılamazsa sonraki açılışta yenileme yine 403 alır ve iptal yeniden fark edilir.
                identity = identity.WithRevokedAt(now);
            }

            Volatile.Write(ref _identity, identity);
        }

        // Önce oturum durur: olayı gören, durmuş bir senkron ve yenileme gözler.
        StopSession();
        _events.WorkerRevoked();
    }

    /// <summary>
    /// Süre dolumu yolu (yenileme ve senkron ortak kullanır): <see cref="AgentEvents.EnrollmentRequired"/> bir kez
    /// üretilir, yenileme ve senkron durur, trafik sürer.
    /// </summary>
    internal void Expire()
    {
        if (Interlocked.Exchange(ref _stopped, 1) != 0)
        {
            return;
        }

        StopSession();
        _events.EnrollmentRequired();
    }

    /// <summary>
    /// Sıkıştırılmış snapshot'ı açar ve katı okur. Açılmış boyut <see cref="SnapshotSerializer.MaxSnapshotBytes"/> ile
    /// parça parça sınırlanır (sıkıştırma bombası); aşım, bozuk gzip ya da geçersiz snapshot false döner.
    /// </summary>
    internal static bool TryDecodeSnapshot(byte[] compressed, [NotNullWhen(true)] out ConfigSnapshot? snapshot)
    {
        ArgumentNullException.ThrowIfNull(compressed);
        snapshot = null;
        return compressed.Length <= SyncProtocol.MaxCompressedSnapshotBytes
            && SnapshotFetcher.Decompress(compressed, out var json) == DecompressResult.Ok
            && SnapshotSerializer.TryDeserialize(json.Span, out snapshot, out _);
    }

    // Kanal seçenekleri kurulumda denetlenir (fail-closed): geçersiz değer ilk bağlantıda değil, Agent kurulurken ve
    // kurucu hiçbir kaynak edinmeden fırlar. Denetim Core'un bileşen kanalı denetimidir (izin listesi, 6M2-1); burada
    // kopyalanmaz.
    private static OutboundHandlerOptions ValidateChannelOptions(AgentChannelOptions? channelOptions)
    {
        var handler = (channelOptions ?? AgentChannelOptions.Default).Handler;
        if (handler is null)
        {
            throw new ArgumentNullException(nameof(channelOptions));
        }

        try
        {
            OutboundGuard.ValidateComponentOptions(handler);
        }
        catch (ArgumentOutOfRangeException error)
        {
            // Ret kurucunun parametresini adlandırır (T-M6-DZ-08 KK-3); Core'un gerekçesi iletide kalır. Core'un parametre
            // son eki atılır: yeni istisna kendi son ekini yazar ve ileti tek son ek taşır.
            throw new ArgumentOutOfRangeException(nameof(channelOptions), ChannelRejectionReason(error));
        }

        return handler;
    }

    // İletinin parametre son eki olmadan metni. Son ek aynı biçimle (aynı kaynak dizesi ve kültür) kurularak bulunur.
    internal static string ChannelRejectionReason(ArgumentException error)
    {
        var suffix = new ArgumentException(string.Empty, error.ParamName).Message;
        return error.ParamName is not null && error.Message.EndsWith(suffix, StringComparison.Ordinal)
            ? error.Message[..^suffix.Length]
            : error.Message;
    }

    // Kimliğin CA'sına sabitlenmiş bileşen kanalları; yenileme, senkron, rapor ve (port verildiyse) sayaç ve log döngüleri
    // eşzamanlı çalışır. Birinin beklenmeyen hatası diğerlerini durdurmaz; hata görünür kılınır (LoopFaulted) ve aynı döngü
    // geri çekilmeyle yeniden başlar (K-026). Kimlik yanıtı (Revoke ya da Expire) oturumu durdurur; çağıranın iptali dışarı
    // taşınır. CA okunamadıysa kanal yoktur: senkron, rapor ve sayaç çalışmaz, yenileme alarm üretir.
    //
    // Sertifika kanala bağlıdır (K-030): kanal kurulurken güncel sertifikanın kopyası bir kez alınır ve kanalın ömrü boyunca
    // sunulur. Senkron, rapor, sayaç ve log döngüleri bir trafik dönemidir ve dönemin kanalını paylaşır; her başarılı
    // yenilemede dönem durur ve yenilenmiş sertifikalı yeni bir kanalla yeniden başlar. Yenileme kanalı denemeye aittir.
    //
    // Grace (K-023 eki): sertifikanın bitiş anı geçince yenileyici dönemi durdurur ve süresi dolmuş sertifikayla yeniler;
    // yenileme başarılı olunca yeni dönem başlar. Eski dönemin bağlantıları süresi dolmuş sertifikayla kurulmuştur; yeni dönem
    // onları kullanmaz. Süresi dolmuş kimlikle açılan oturum (açılış karar tablosunun grace satırı) dönemi ancak bu
    // yenilemeden sonra başlatır.
    private async Task RunSessionAsync(AgentIdentity identity, CancellationToken cancellationToken)
    {
        using var session = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        using var ca = Pem.TryLoadSingleCertificate(identity.CaCertificatePem, out var loaded) ? loaded : null;
        _credentials.Update(identity);
        var renewer = new CertificateRenewer(ca is null ? null : () => NewChannel(ca, _credentials.ForHandshake()),
            _store, _credentials, _events, _metrics, _timeProvider, _renewalStepLock,
            token => BeforeRenewalStep?.Invoke(token) ?? Task.CompletedTask);
        using var gate = new TrafficGate(paused: identity.NotAfter <= _timeProvider.GetUtcNow());
        TrafficPeriod? traffic = null;
        Volatile.Write(ref _session, session);
        try
        {
            // Döngü fabrikaları: ilk başlatma ve yeniden başlatma aynı fabrikayı kullanır; fabrika döngü kaydıyla birlikte
            // tutulur. Yenileme güncel kimlikle başlar: yeniden başlayan döngü önceki yenilemenin sertifikasını korur, eski
            // kimliğin yenileme anını beklemez.
            Func<CancellationToken, Task<RenewalStop>> renewal = token => renewer.RunAsync(
                Volatile.Read(ref _identity) ?? identity, renewed => Volatile.Write(ref _identity, renewed),
                () => PauseTraffic(gate), () => RestartTraffic(gate), token);
            List<SessionLoop> loops = [new(RenewalLoop, renewal, renewal(session.Token), session.Token, null, false)];
            var faults = new Dictionary<string, int>(StringComparer.Ordinal);
            while (true)
            {
                // Sinyal durumdan önce alınır: denetimden sonra gelen sürdürme bu sinyali tamamlar ve kaçırılmaz.
                var changed = gate.Changed;
                if (traffic is { Token.IsCancellationRequested: true } && !loops.Exists(l => l.Traffic))
                {
                    traffic.Dispose();
                    traffic = null;
                    _connection.Disconnect(null);
                }

                if (traffic is null && ca is not null && !session.IsCancellationRequested
                    && gate.TryBegin(session.Token) is { } period)
                {
                    traffic = StartTraffic(ca, identity.Environment, period, loops);
                }

                if (loops.Count == 0)
                {
                    break;
                }

                var done = await Task.WhenAny(loops.Select(l => (Task)l.Task).Append(changed)).ConfigureAwait(false);
                if (ReferenceEquals(done, changed))
                {
                    continue;
                }

                var index = loops.FindIndex(l => ReferenceEquals(l.Task, done));
                var loop = loops[index];
                loops.RemoveAt(index);
                if (loop.Traffic && loop.Token.IsCancellationRequested)
                {
                    // Dönem durdu (grace ya da oturumun iptali): döngünün sonucu ve hatası yok sayılır.
                    _ = done.Exception;
                    continue;
                }

                RenewalStop stop;
                try
                {
                    // Görev bitti; await AggregateException'ı açar ve döngünün kendi istisnasını verir.
                    stop = await loop.Task.ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (session.IsCancellationRequested)
                {
                    // Kapanış, Revoke ya da Expire: olağan bitiş.
                    continue;
                }
                catch (Exception ex)
                {
                    // Beklenmeyen hata (K-026): görünür kılınır ve aynı döngü n. hatadan sonra geri çekilmeyle yeniden
                    // başlar; diğerleri sürer. n oturum boyunca sıfırlanmaz. Senkron göstergesi yeniden bağlanana dek 0'dır.
                    LoopFaulted(loop.Name, ex);
                    loop.OnFault?.Invoke();
                    var failures = faults[loop.Name] = faults.GetValueOrDefault(loop.Name) + 1;
                    loops.Add(loop with { Task = RestartAsync(failures, loop.Run, loop.Token) });
                    continue;
                }

                if (stop == RenewalStop.Expired && loop.Traffic && traffic is { } expired && OnTrafficExpired(gate, expired))
                {
                    continue;
                }

                Stop(stop);
            }
        }
        finally
        {
            traffic?.Dispose();
            _credentials.ReleaseRetired();
            Volatile.Write(ref _session, null);
            _connection.Disconnect(null);
        }

        // Oturumu Revoke ya da Expire durdurduysa trafik sürer; çağıranın iptali dışarı taşınır.
        cancellationToken.ThrowIfCancellationRequested();
    }

    // Kimliğin CA'sına sabitlenmiş, verilen sertifikayı ömrü boyunca sunan bileşen kanalı (K-029 seçenekleriyle, K-030);
    // sertifika null ise sunulmaz. Sertifika bir ForHandshake kopyasıdır ve dispose edilmez (pM-2): kanalın dispose'u süren
    // bağlantı kurulumunu bitirmez (T-M5b-DZ-09, T-M6-DZ-05). Kopya GC'ye bırakılır; kaynağını WorkerCredentials emeklilik
    // süresince tutar.
    private ControlPlaneChannel NewChannel(X509Certificate2 ca, X509Certificate2? certificate) =>
        new ControlPlaneChannel(_guard,
            OutboundTlsSettings.ForPinnedRootsWithClientCertificate(
                [ca], WorkloadIdentity.ControlPlaneUri, certificate, _timeProvider),
            _options.ControlPlaneUrl, _timeProvider, _channelOptions);

    // Yeni trafik dönemi: kendi kanalı ve istemcileriyle senkron, rapor ve (port verildiyse) sayaç ve log döngüleri;
    // döngüler dönemin belirteciyle başlar ve yeniden başlar. Dönemin kanalı başlangıçtaki güncel sertifikayı sunar; dönem
    // o sertifikanın PEM'ini tutar. İkisi yenileyicinin adımlarıyla aynı kilitte okunur: yenileme ikisini birlikte değiştirir
    // ve dönem birini eski, ötekini yeni görmez (pM-2).
    private TrafficPeriod StartTraffic(
        X509Certificate2 ca, string environment, CancellationToken period, List<SessionLoop> loops)
    {
        string? certificatePem;
        X509Certificate2? certificate;
        lock (_renewalStepLock)
        {
            certificatePem = Identity?.CertificatePem;
            certificate = _credentials.ForHandshake();
        }

        var channel = NewChannel(ca, certificate);
        Reporter? reporter = null;
        var identitySync = _identityActivator is null
            ? null
            : new IdentitySync(channel, _identityActivator, _store, _events, _metrics, _timeProvider,
                environment, () => AppliedIdentitySet, SetAppliedIdentitySet, () => reporter!.ReportNow());
        var sync = new SyncClient(channel, _activator, _store, _events, _metrics, _timeProvider,
            environment, () => Applied, applied => Volatile.Write(ref _applied, applied),
            () => reporter!.ReportNow(), identitySync, _tracingControl, _connection);
        reporter = new Reporter(channel, sync.BuildReport, _timeProvider);
        Add(SyncLoop, sync.RunAsync, sync.MarkLoopFaulted);
        Add(ReportLoop, reporter.RunAsync, null);
        if (_counterExchange is not null)
        {
            // Rapordan bağımsız döngü: anlık rapor (ReportNow) sayaç turunu tetiklemez.
            var counters = new CounterSync(channel, _counterExchange, environment, _metrics, _timeProvider);
            Add(CountersLoop, counters.RunAsync, null);
        }

        if (_logSender is { } logs)
        {
            Add(LogsLoop, token => logs.RunAsync(channel, token), null);
        }

        return new TrafficPeriod(period, channel, certificatePem);

        void Add(string name, Func<CancellationToken, Task<RenewalStop>> run, Action? onFault) =>
            loops.Add(new SessionLoop(name, run, run(period), period, onFault, true));
    }

    // Grace başladı (yenileyici) ya da CP süre dolumunu bildirdi: dönem durur; gösterge yeni dönem bağlanana dek 0'dır.
    // Gösterge iptalden önce ve aynı kilitte 0 olur: dönemin durduğunu (döngülerin bitişini) gören göstergeyi 0 görür, geç
    // dönen yanıt onu yeniden 1 yapamaz.
    private void PauseTraffic(TrafficGate gate) => _connection.Disconnect(gate.Pause);

    // Başarılı yenileme (yenileyicinin kilitli adımı) ya da eski sertifikanın süre dolumu yanıtı: süren dönem durur ve kapı
    // açılır; oturum döngüsü eski dönemin döngüleri bitince kanalını bırakır ve yeni dönemi güncel sertifikalı yeni kanalla
    // başlatır (K-030). Gösterge 1 → 0 → 1 olur ve SyncConnected yeni dönemde yeniden üretilir. Dönem zaten durmuşsa (grace,
    // süre dolumu yanıtı) duraklatma etkisizdir: kapı kapalıdır ve gösterge 0'dır; yalnız kapı açılır.
    private void RestartTraffic(TrafficGate gate)
    {
        PauseTraffic(gate);
        gate.Resume();
    }

    // Trafik döngüsünün 401 client_certificate_expired yanıtı; oturum sürerse true. Karar yenileyicinin adımlarıyla aynı
    // kilittedir (T-M6c-08): okunan kimlik ile duraklatma arasında yenileme bitip yeniden kurma kaybolamaz.
    // - Kimlik dönem başladıktan sonra yenilendi: yanıt dönemin eski sertifikasının yanıtıdır; dönem yeni kanalla yeniden
    //   başlar. Yenileme dönemi zaten yeniden kurar; bu dal, döngünün bitişi ile bu karar arasında tamamlanan yenilemeye
    //   karşı güvencedir.
    // - Kimlik yerel saatte grace içinde (karar yerel saatle; tasarım kararı 2): dönem durur; yenileyici süresi dolmuş
    //   sertifikayla yeniler ya da uçuştaki yenilemesi başarılı olur ve dönemi yeniden başlatır.
    // - Öteki durumda (yerel saatte geçerli sertifika) yanıt bugünkü süre dolumu yoludur: false.
    private bool OnTrafficExpired(TrafficGate gate, TrafficPeriod period)
    {
        lock (_renewalStepLock)
        {
            if (Identity is not { } current)
            {
                return false;
            }

            if (!string.Equals(current.CertificatePem, period.CertificatePem, StringComparison.Ordinal))
            {
                RestartTraffic(gate);
                return true;
            }

            if (current.IsInGraceAt(_timeProvider.GetUtcNow()))
            {
                PauseTraffic(gate);
                return true;
            }

            return false;
        }
    }

    // Sayaç olaydan önce artar: olayı gören, sayacı artmış görür. Olaya yalnız tür adı gider; istisnanın mesajı yol ya da
    // sunucudan gelen metin içerebilir.
    private void LoopFaulted(string loop, Exception exception)
    {
        _metrics.LoopFaulted(loop);
        _events.SessionLoopFaulted(loop, exception.GetType().FullName ?? exception.GetType().Name);
    }

    // Hatalı döngü Backoff.Delay(failures) kadar bekleyip yeniden başlar (K-026). Bekleme CancellationTokenSource
    // zamanlayıcısıyladır (Task.Delay kayıt ve yenileme beklemelerine ayrılmıştır). Oturumun iptali (kapanış, Revoke ya da
    // Expire) bekleyen yeniden başlatmayı da iptal eder: döngü yeniden çalışmaz.
    private async Task<RenewalStop> RestartAsync(
        int failures, Func<CancellationToken, Task<RenewalStop>> run, CancellationToken cancellationToken)
    {
        await Backoff.WaitAsync(Backoff.Delay(failures), _timeProvider, cancellationToken).ConfigureAwait(false);
        return await run(cancellationToken).ConfigureAwait(false);
    }

    private void Stop(RenewalStop stop)
    {
        if (stop == RenewalStop.Revoked)
        {
            Revoke();
        }
        else
        {
            Expire();
        }
    }

    // Gösterge iptalden önce ve aynı kilitte 0 olur: durma olayını gören göstergeyi 0 görür ve durmadan sonra geç dönen
    // yanıt göstergeyi 1 yapamaz, SyncConnected üretemez.
    private void StopSession() => _connection.Disconnect(CancelSession);

    private void CancelSession()
    {
        try
        {
            Volatile.Read(ref _session)?.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Oturum zaten bitti.
        }
    }

    // Açılış karar tablosu; oturumun kimliğini, kayıt yapılamadıysa null döndürür. Bu açılış işidir, istek yolu değildir;
    // dosyalar bir kez okunur. Yerel durum (sıkıştırılmış snapshot ve kimlik kümesi) yalnız bu yöntemin durum makinesinde
    // yaşar ve açılış bitince bırakılır; RunAsync'in süresiz durum makinesinde taşınmaz.
    private async Task<AgentIdentity?> OpenAsync(CancellationToken cancellationToken)
    {
        var state = LoadLocalState();
        var identity = state.Identity;
        var now = _timeProvider.GetUtcNow();
        if (identity is not null && (identity.IsValidAt(now) || (identity.IsInGraceAt(now) && !HasNewToken(identity))))
        {
            // 1. durum (token yok sayılır) ya da grace satırı (2. durum önceliklidir; oturum senkrondan önce yeniler).
            ActivateLocalIdentitySet(state);
            ActivateLocalSnapshot(state);
            return identity;
        }

        // 2. durum yeniden kayıttır; kalıcı ret ve diğer durumlar 3. durumdur. Kayıt bitene dek yerel snapshot
        // etkinleşmez; kayıt yapılamazsa eski kimliğin ortamında etkinleşir ve trafik sürer (MR-1, MR-2).
        identity = await EnrollAsync(identity, cancellationToken).ConfigureAwait(false);
        if (identity is null)
        {
            _events.EnrollmentRequired();
            ActivateLocalIdentitySet(state);
            ActivateLocalSnapshot(state);
        }

        return identity;
    }

    // Kimlik geçerli değilken: token varsa ve id'si kimliğinkinden farklıysa kayıt yapılır (yerel snapshot bu sürede
    // çalıştırılmaz). Kalıcı retde ya da kayıt yapılamıyorsa null döner.
    private async Task<AgentIdentity?> EnrollAsync(AgentIdentity? current, CancellationToken cancellationToken)
    {
        if (!HasNewToken(current)
            || _options.EnrollmentToken is not { } token
            || _options.EnrollmentTokenText is not { } tokenText)
        {
            return null;
        }

        var enrollment = new EnrollmentClient(_options, _guard, _store, _events, _timeProvider, _channelOptions);
        var identity = await enrollment.EnrollAsync(token, tokenText, cancellationToken).ConfigureAwait(false);
        if (identity is not null)
        {
            // Kimlik yazıldı ve snapshot.bin silindi; eski kimliğin uygulanan durumu ve yerel kimlik kümesi yeni kimliğe
            // taşınmaz (MR-4). Küme silinemezse kayıt yine geçerlidir; sonraki açılış başka ortamın kümesini
            // etkinleştirmez (ortam eşleşmesi kuralı).
            Volatile.Write(ref _identity, identity);
            Volatile.Write(ref _applied, null);
            SetAppliedIdentitySet(null);
            try
            {
                _store.DeleteIdentitySet();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _events.LocalStateWriteFailed(AgentStateStore.ReasonIdentitySet);
            }

            _events.Enrolled(identity.WorkerId, identity.Environment);
        }

        return identity;
    }

    // Açılış karar tablosunun 2. satırının koşulu: token verilmiş ve id'si kimliğinkinden farklı.
    private bool HasNewToken(AgentIdentity? current) =>
        _options.EnrollmentToken is { } token && _options.EnrollmentTokenText is not null
        && !string.Equals(token.Id, current?.EnrollmentTokenId, StringComparison.Ordinal);

    private AgentLocalState LoadLocalState()
    {
        var state = _store.Load(includeIdentitySet: _identityActivator is not null);
        foreach (var reason in state.Unreadable)
        {
            _events.LocalStateUnreadable(reason);
        }

        Volatile.Write(ref _identity, state.Identity);
        return state;
    }

    // Yerel kimlik kümesi (MR-2): snapshot'tan hemen önce, ilk beklemeden önce etkinleşir; kimliğin ortamında değilse
    // kullanılmaz (MR-4).
    private void ActivateLocalIdentitySet(AgentLocalState state)
    {
        if (_identityActivator is not null && state.IdentitySet is { } file
            && IdentitySync.ActivateLocal(_identityActivator, file, state.Identity?.Environment, _events) is { } applied)
        {
            SetAppliedIdentitySet(applied);
        }
    }

    // Gösterge çiftle birlikte güncellenir: uygulanan nesil, yoksa 0.
    private void SetAppliedIdentitySet(IdentitySetIdentity? applied)
    {
        Volatile.Write(ref _identitySet, applied);
        _metrics.SetIdentityGeneration(applied?.Generation ?? 0);
    }

    private void ActivateLocalSnapshot(AgentLocalState state)
    {
        if (state.CompressedSnapshot is null)
        {
            return;
        }

        if (!TryDecodeSnapshot(state.CompressedSnapshot, out var snapshot))
        {
            _events.LocalStateUnreadable(AgentStateStore.ReasonSnapshot);
            return;
        }

        // Worker yalnız kendi ortamının yapılandırmasını çalıştırır (MR-4): kimliksiz ya da başka ortamın snapshot'ı
        // (ör. yeniden kayıttan kalan) etkinleşmez.
        if (state.Identity is null
            || !string.Equals(snapshot.Environment.Name, state.Identity.Environment, StringComparison.Ordinal))
        {
            _events.LocalStateUnreadable(AgentStateStore.ReasonSnapshotMismatch);
            return;
        }

        var activation = _activator.Activate(snapshot);
        if (activation.Status == SnapshotActivationStatus.Rejected)
        {
            var code = activation.Errors.Count > 0 ? activation.Errors[0].Code : UnknownRejectCode;
            _events.LocalSnapshotRejected(activation.Revision, code);
            return;
        }

        Volatile.Write(ref _applied, new AppliedState(activation.Environment, activation.Revision));
        _events.LocalSnapshotActivated(activation.Environment, activation.Revision);
    }

    // Oturum döngüsü: adı, fabrikası (yeniden başlatma aynı fabrikayı kullanır), görevi, belirteci (yenilemede oturumun,
    // trafik döngüsünde dönemin) ve hata eylemi.
    private sealed record SessionLoop(
        string Name, Func<CancellationToken, Task<RenewalStop>> Run, Task<RenewalStop> Task, CancellationToken Token,
        Action? OnFault, bool Traffic);

    // Trafik döneminin belirteci, kanalı ve kanalın sunduğu sertifikanın PEM'i; kanal dönemin döngüleri bitince bırakılır,
    // kanalın sertifikası dispose edilmez (pM-2). Belirteç kaynağı oturumundur (TrafficGate.TryBegin): kapı onu kilit
    // dışında iptal edebilir, bu yüzden kaynaklar oturum bitince bırakılır.
    private sealed class TrafficPeriod(CancellationToken token, ControlPlaneChannel channel, string? certificatePem)
        : IDisposable
    {
        internal CancellationToken Token => token;

        internal string? CertificatePem => certificatePem;

        public void Dispose() => channel.Dispose();
    }

    // Trafik dönemlerinin kapısı: yenileyici grace başlayınca süren dönemi iptal eder (Pause); her başarılı yenilemede süren
    // dönemi iptal edip kapıyı açar (Pause, Resume); oturum döngüsü yeni dönemi yalnız kapı açıkken başlatır (TryBegin). Dönem
    // kaynakları oturumun sonuna dek bırakılmaz; iptal kilit dışındadır ve bırakılmış bir kaynağa denk gelmez.
    private sealed class TrafficGate(bool paused) : IDisposable
    {
        private readonly List<CancellationTokenSource> _sources = [];

        private readonly Lock _lock = new();
        private bool _paused = paused;
        private CancellationTokenSource? _period;
        private TaskCompletionSource _changed = NewSignal();

        // Kapı açılınca tamamlanan sinyal.
        internal Task Changed
        {
            get
            {
                lock (_lock)
                {
                    return _changed.Task;
                }
            }
        }

        internal void Pause()
        {
            CancellationTokenSource? period;
            lock (_lock)
            {
                _paused = true;
                period = _period;
                _period = null;
            }

            period?.Cancel();
        }

        internal void Resume()
        {
            TaskCompletionSource changed;
            lock (_lock)
            {
                if (!_paused)
                {
                    return;
                }

                _paused = false;
                changed = _changed;
                _changed = NewSignal();
            }

            changed.TrySetResult();
        }

        // Kapı açıksa oturuma bağlı yeni dönemin belirteci; kapalıysa null.
        internal CancellationToken? TryBegin(CancellationToken session)
        {
            lock (_lock)
            {
                if (_paused)
                {
                    return null;
                }

                _period = CancellationTokenSource.CreateLinkedTokenSource(session);
                _sources.Add(_period);
                return _period.Token;
            }
        }

        // Oturum bitince, bütün döngüler durduktan sonra çağrılır.
        public void Dispose()
        {
            lock (_lock)
            {
                _period = null;
                foreach (var source in _sources)
                {
                    source.Dispose();
                }

                _sources.Clear();
            }
        }

        private static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);
    }
}

/// <summary>Son etkinleştirilen snapshot'ın (ortam, revizyon) çifti.</summary>
internal sealed record AppliedState(string Environment, long Revision);
