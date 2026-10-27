using System.Globalization;
using System.Net;
using System.Text.Json;
using AiConvertor.Agent.Channel;
using AiConvertor.Agent.Identity;
using AiConvertor.Agent.State;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Security;
using AiConvertor.Core.Sync;

namespace AiConvertor.Agent.Sync;

/// <summary>
/// Agent'ın senkron döngüsü (MR-14; docs/senkron-protokolu.md "Ajan: senkron döngüsü"). Kontrol düzlemine kendisi
/// bağlanır: HTTP/2 olay akışı (<c>events</c>), HTTP/2 kullanılamazsa 10 dk'lığına uzun yoklama (<c>poll</c>).
/// Bildirilen revizyonun içeriğini çeker ve doğrular; yalnız tam, geçerli ve kendi ortamına ait içeriği etkinleştirir ve
/// <c>snapshot.bin</c>'e şifreli yazar. Taşıma hatasında etkinleştirme yapmaz, geri çekilmeyle yeniden bağlanır ve
/// trafik etkin revizyonla sürer (MR-1). Kimlik kümesi senkronu verildiyse istekler <c>identity_since</c> taşır ve
/// <c>identity</c> satırları <see cref="IdentitySync"/>'e devredilir (docs/senkron-protokolu.md "Ajan: kimlik kümesi").
/// İzleme portu verildiyse istekler <c>tracing_id</c> taşır ve <c>tracing</c> satırı porta aktarılır
/// (docs/senkron-protokolu.md "Ajan: izleme komutu").
/// Döngü yalnız iptal ya da kimlik yanıtıyla (403 <c>worker_unknown</c>, 401 <c>client_certificate_expired</c>) biter.
/// İş parçacığı güvenli değildir: tek döngü çalışır; rapor durumu (<see cref="BuildReport"/>) başka iş parçacığından
/// okunabilir.
/// </summary>
internal sealed class SyncClient
{
    internal const string EventsTransport = "events";
    internal const string PollTransport = "poll";
    internal const string Http2Unavailable = "http2_unavailable";

    /// <summary>Bağlantı nedeni: döngü beklenmeyen bir istisnayla bitti ve yeniden başlatılacak (K-026).</summary>
    internal const string LoopFaulted = "loop_faulted";

    /// <summary>Olay akışında satırsız geçebilecek en uzun süre: üç kalp atışı (45 sn); sonra bağlantı yeniden kurulur.</summary>
    internal static readonly TimeSpan SilenceTimeout = 3 * SyncProtocol.HeartbeatInterval;

    /// <summary>Uzun yoklama isteğinin süresi: sunucunun 30 sn'lik beklemesi artı bir kalp atışı (45 sn).</summary>
    internal static readonly TimeSpan PollRequestTimeout = SyncProtocol.PollTimeout + SyncProtocol.HeartbeatInterval;

    /// <summary>Uzun yoklamaya geçildikten bu süre sonra olay akışı yeniden denenir.</summary>
    internal static readonly TimeSpan EventsRetryAfter = TimeSpan.FromMinutes(10);

    /// <summary>
    /// Uzun yoklamanın 200 yanıtında okunan en çok satır: fark olan her tür için bir satır (<c>identity</c>,
    /// <c>tracing</c>, <c>revision</c>).
    /// </summary>
    internal const int MaxPollLines = 3;

    private readonly ControlPlaneChannel _channel;
    private readonly SnapshotFetcher _fetcher;
    private readonly ISnapshotActivator _activator;
    private readonly AgentStateStore _store;
    private readonly AgentEvents _events;
    private readonly SyncConnectionState _connection;
    private readonly TimeProvider _timeProvider;
    private readonly string _environment;
    private readonly Func<AppliedState?> _applied;
    private readonly Action<AppliedState> _setApplied;
    private readonly Action _reportNow;
    private readonly IdentitySync? _identity;
    private readonly ITracingControl? _tracing;
    private RejectedRevision? _rejected;
    private int _failures;
    private long _tracingId;

    /// <param name="channel">Kimliğin CA'sına sabitlenmiş kanal.</param>
    /// <param name="activator">Etkinleştirme portu.</param>
    /// <param name="store">Yerel durum; uygulanan snapshot buraya yazılır.</param>
    /// <param name="events">Olaylar.</param>
    /// <param name="metrics">Bağlantı göstergesi; yalnız <paramref name="connection"/> verilmediyse kullanılır.</param>
    /// <param name="timeProvider">Süreler ve beklemeler.</param>
    /// <param name="environment">Kimliğin ortamı; Worker yalnız bu ortamın içeriğini çalıştırır (MR-4).</param>
    /// <param name="applied">Son etkinleştirilen (ortam, revizyon) çifti.</param>
    /// <param name="setApplied">Etkinleştirmeden sonra çifti günceller.</param>
    /// <param name="reportNow">Applied ya da Rejected'tan hemen sonra rapor ister.</param>
    /// <param name="identity">
    /// Kimlik kümesi senkronu; null ise istekler <c>identity_since</c> taşımaz ve <c>identity</c> satırları yok sayılır
    /// (M5c davranışı).
    /// </param>
    /// <param name="tracing">
    /// İzleme portu (Gateway uygular); null ise istekler <c>tracing_id</c> taşımaz ve <c>tracing</c> satırları yok sayılır.
    /// </param>
    /// <param name="connection">
    /// Göstergenin ve bağlantı olaylarının kilidi; Agent oturum boyunca tek örneği her dönemin istemcisine verir ve dönemi
    /// onun üzerinden durdurur. Null ise istemci kendi örneğini kurar.
    /// </param>
    internal SyncClient(
        ControlPlaneChannel channel, ISnapshotActivator activator, AgentStateStore store, AgentEvents events,
        AgentMetrics metrics, TimeProvider timeProvider, string environment, Func<AppliedState?> applied,
        Action<AppliedState> setApplied, Action reportNow, IdentitySync? identity = null, ITracingControl? tracing = null,
        SyncConnectionState? connection = null)
    {
        _channel = channel;
        _fetcher = new SnapshotFetcher(channel, timeProvider);
        _activator = activator;
        _store = store;
        _events = events;
        _connection = connection ?? new SyncConnectionState(metrics, events);
        _timeProvider = timeProvider;
        _environment = environment;
        _applied = applied;
        _setApplied = setApplied;
        _reportNow = reportNow;
        _identity = identity;
        _tracing = tracing;
    }

    /// <summary>Son reddedilen revizyon ve kodu; ret yoksa null.</summary>
    internal RejectedRevision? Rejected => Volatile.Read(ref _rejected);

    /// <summary>
    /// İsteklerin <c>tracing_id</c>'si: porta son uygulanan komutun belirteci, yoksa 0. Yeni trafik dönemi 0'dan başlar; CP
    /// güncel oturumu kalan süresiyle yeniden bildirir ve bitiş aynı kalır.
    /// </summary>
    internal long TracingId => Volatile.Read(ref _tracingId);

    /// <summary>
    /// Döngü beklenmeyen bir istisnayla bitti (K-026): gösterge 0 olur ve <c>SyncDisconnected("loop_faulted")</c> bir kez
    /// üretilir. Yeniden başlatılan döngü bağlanınca <c>SyncConnected</c> yeniden üretilir. Döngü çalışmıyorken çağrılır.
    /// </summary>
    internal void MarkLoopFaulted() => _connection.MarkDisconnected(LoopFaulted);

    /// <summary>
    /// Senkron döngüsü. Kimlik yanıtında durma nedenini döndürür; başka biçimde bitmez. <paramref name="cancellationToken"/>
    /// trafik döneminin belirtecidir: dönem durduktan sonra dönen yanıt bağlantı bildirmez (<see cref="SyncConnectionState"/>).
    /// </summary>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal async Task<RenewalStop> RunAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset? pollUntil = null;
        while (true)
        {
            Cycle cycle;
            if (pollUntil is { } until && _timeProvider.GetUtcNow() < until)
            {
                cycle = await PollAsync(until, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                pollUntil = null;
                cycle = await EventsAsync(cancellationToken).ConfigureAwait(false);
            }

            switch (cycle.Kind)
            {
                case CycleKind.Stopped:
                    return cycle.Stop!.Value;
                case CycleKind.Fallback:
                    // Sunucuya ulaşıldı ama HTTP/2 yok: geri çekilmeden uzun yoklamaya geçilir.
                    pollUntil = _timeProvider.GetUtcNow() + EventsRetryAfter;
                    if (!_connection.IsConnectedVia(PollTransport))
                    {
                        _connection.MarkDisconnected(Http2Unavailable, cancellationToken);
                        Connected(PollTransport, cancellationToken);
                    }

                    break;
                case CycleKind.RetryEvents:
                    pollUntil = null;
                    break;
                case CycleKind.Ended:
                    // Normal akış sonu (5 dk ya da CP kapanışı): geri çekilme ve SyncDisconnected yoktur; kısa rastgele
                    // gecikme, aynı anda yeniden bağlanan Worker'ları dağıtır.
                    await Backoff.WaitAsync(Backoff.ReconnectDelay(), _timeProvider, cancellationToken).ConfigureAwait(false);
                    break;
                default:
                    _connection.MarkDisconnected(cycle.Reason!, cancellationToken);
                    _failures++;
                    await Backoff.WaitAsync(Backoff.Delay(_failures), _timeProvider, cancellationToken).ConfigureAwait(false);
                    break;
            }
        }
    }

    /// <summary>
    /// Rapor gövdesi: <c>applied_revision</c> uygulanan çiftin ortamı kimliğinkiyle aynıysa onun revizyonudur, aksi
    /// null; son reddedilen revizyon ve kodu; desteklenen en yüksek şema sürümü. Kimlik kümesi senkronu verildiyse
    /// uygulanan kimlik nesli (aynı kural) ve son reddedilen nesil ile kodu; verilmediyse kimlik alanları null'dır.
    /// </summary>
    internal WorkerReport BuildReport()
    {
        var rejected = Rejected;
        var rejectedIdentity = _identity?.Rejected;
        return new WorkerReport
        {
            AppliedRevision = AppliedRevision(_applied(), _environment),
            RejectedRevision = rejected?.Revision,
            RejectedCode = rejected?.Code,
            MaxSchemaVersion = SnapshotSerializer.CurrentSchemaVersion,
            AppliedIdentityGeneration = _identity?.AppliedGeneration,
            RejectedIdentityGeneration = rejectedIdentity?.Generation,
            RejectedIdentityCode = rejectedIdentity?.Code,
        };
    }

    /// <summary>
    /// Bir revizyon olayını işler. R uygulanan revizyona (aynı ortamda) ya da son reddedilen revizyona eşitse yok sayılır.
    /// Aksi halde içerik çekilir; yalnız doğrulanmış içerik etkinleştiriciye verilir.
    /// </summary>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal async Task<RevisionResult> HandleRevisionAsync(long revision, CancellationToken cancellationToken)
    {
        if (AppliedRevision(_applied(), _environment) == revision || Rejected?.Revision == revision)
        {
            return new RevisionResult(RevisionOutcome.Ignored);
        }

        var fetch = await _fetcher.FetchAsync(revision, _environment, cancellationToken).ConfigureAwait(false);
        switch (fetch.Kind)
        {
            case SnapshotFetchKind.NotFound:
                return new RevisionResult(RevisionOutcome.NotFound);
            case SnapshotFetchKind.Failed:
                return new RevisionResult(RevisionOutcome.Failed, fetch.Code);
            case SnapshotFetchKind.Stop:
                return new RevisionResult(RevisionOutcome.Stopped, Stop: fetch.Stop);
            case SnapshotFetchKind.Rejected:
                Reject(revision, fetch.Code!);
                return new RevisionResult(RevisionOutcome.Rejected);
        }

        var activation = _activator.Activate(fetch.Snapshot!);
        switch (activation.Status)
        {
            case SnapshotActivationStatus.Applied:
                Persist(fetch.Compressed);
                _setApplied(new AppliedState(activation.Environment, activation.Revision));
                _events.RevisionApplied(revision);
                _reportNow();
                return new RevisionResult(RevisionOutcome.Applied);
            case SnapshotActivationStatus.Unchanged:
                _setApplied(new AppliedState(activation.Environment, activation.Revision));
                return new RevisionResult(RevisionOutcome.Unchanged);
            default:
                Reject(revision, activation.Errors.Count > 0 ? activation.Errors[0].Code : WorkerAgent.UnknownRejectCode);
                return new RevisionResult(RevisionOutcome.Rejected);
        }
    }

    /// <summary>Olay akışının <c>since</c>'i: uygulanan çiftin ortamı kimliğinkiyle aynıysa onun revizyonu, aksi 0.</summary>
    internal static long Since(AppliedState? applied, string environment) => AppliedRevision(applied, environment) ?? 0;

    /// <summary>Rapordaki <c>applied_revision</c>: uygulanan çiftin ortamı kimliğinkiyle aynıysa onun revizyonu, aksi null.</summary>
    internal static long? AppliedRevision(AppliedState? applied, string environment) =>
        applied is not null && string.Equals(applied.Environment, environment, StringComparison.Ordinal)
            ? applied.Revision
            : null;

    /// <summary>
    /// Olay satırını gevşek ve tek okumayla okur: <c>revision</c> olayının pozitif revizyonunu, <c>identity</c> olayının
    /// pozitif neslini ya da <c>tracing</c> olayının komutunu döndürür. Kalp atışı, bilinmeyen tür, değersiz ya da pozitif
    /// olmayan değerli olay boştur; <c>tracing_id</c>'si (≥ 0) ya da <c>tracing_seconds</c>'ı (0–300) eksik ya da sınır
    /// dışı izleme olayı da boştur. Bilinmeyen alanlar yok sayılır.
    /// </summary>
    /// <exception cref="JsonException">
    /// Satır JSON değil, zorunlu <c>type</c> alanı yok ya da sayı alanlarından biri sayı değil.
    /// </exception>
    internal static SyncLine ParseEvent(ReadOnlySpan<byte> line)
    {
        var syncEvent = SyncJson.ReadClient(line, SyncJsonContext.Client.SyncEvent);
        return syncEvent.Type switch
        {
            SyncEventTypes.Revision when syncEvent.Revision is > 0 and var revision => new SyncLine(revision, null),
            SyncEventTypes.Identity when syncEvent.Generation is > 0 and var generation => new SyncLine(null, generation),
            SyncEventTypes.Tracing when syncEvent is
            {
                TracingId: >= 0 and { } id,
                TracingSeconds: >= 0 and <= SyncProtocol.MaxTracingSeconds and { } seconds,
            } => new SyncLine(null, null, new TracingCommand(id, syncEvent.ProxyId, seconds)),
            _ => default,
        };
    }

    /// <summary><see cref="ParseEvent"/>'in revizyonu; revizyon olayı değilse null.</summary>
    /// <exception cref="JsonException">Satır okunamadı (<see cref="ParseEvent"/>).</exception>
    internal static long? ParseRevision(ReadOnlySpan<byte> line) => ParseEvent(line).Revision;

    /// <summary>
    /// Kimlik yanıtı: 403 <c>worker_unknown</c> iptal, 401 <c>client_certificate_expired</c> süre dolumudur. Diğer 401'ler
    /// (ör. sertifika sunulmadı) geçicidir: yanlış bir iptal senkronu kalıcı durdururdu.
    /// </summary>
    internal static RenewalStop? StopFor(int status, string? code) => (status, code) switch
    {
        (403, SyncErrorCodes.WorkerUnknown) => RenewalStop.Revoked,
        (401, SyncErrorCodes.ClientCertificateExpired) => RenewalStop.Expired,
        _ => null,
    };

    // Olay akışı: HTTP/2 (Exact). Windows'ta (SChannel) ALPN'de HTTP/2 sunmayan sunucu el sıkışmayı reddeder; bu sürüm
    // anlaşması hatası diğer TLS hatalarından ayırt edilemez. Bu yüzden TLS hatasında istek bir kez 1.1'e inebilir olarak
    // yinelenir: yanıt 2.0'dan küçükse ya da 400 http2_required ise HTTP/2 yoktur; yine TLS hatası taşıma hatasıdır.
    private async Task<Cycle> EventsAsync(CancellationToken cancellationToken)
    {
        var cycle = await EventsAsync(HttpVersionPolicy.RequestVersionExact, cancellationToken).ConfigureAwait(false);
        return cycle.Kind == CycleKind.SecureFailure
            ? await EventsAsync(HttpVersionPolicy.RequestVersionOrLower, cancellationToken).ConfigureAwait(false)
            : cycle;
    }

    // Tek olay akışı bağlantısı. 45 sn satırsız kalan bağlantı kesilip yeniden kurulur; bekleme satır (revizyon, kimlik
    // kümesi ve yeniden denemesi) işlenirken durdurulur (çekimler kendi süreleriyle sınırlıdır).
    private async Task<Cycle> EventsAsync(HttpVersionPolicy versionPolicy, CancellationToken cancellationToken)
    {
        using var silence = new CancellationTokenSource(SilenceTimeout, _timeProvider);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, silence.Token);
        try
        {
            var path = SyncProtocol.EventsPath + "?since=" + Invariant(Since(_applied(), _environment))
                + IdentitySinceQuery(_identity?.Since) + TracingQuery();
            using var response = await _channel.GetAsync(path, versionPolicy, ndjson: true, linked.Token)
                .ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                return await StatusCycleAsync(response, linked.Token).ConfigureAwait(false);
            }

            if (response.Version < HttpVersion.Version20)
            {
                return Cycle.Fallback;
            }

            Connected(EventsTransport, cancellationToken);
            var stream = await response.Content.ReadAsStreamAsync(linked.Token).ConfigureAwait(false);
            var reader = new NdjsonReader(stream);
            while (await reader.ReadLineAsync(linked.Token).ConfigureAwait(false) is { } line)
            {
                silence.CancelAfter(Timeout.InfiniteTimeSpan);
                if (await HandleLineAsync(ParseEvent(line.Span), cancellationToken).ConfigureAwait(false) is { } end)
                {
                    return end;
                }

                _failures = 0;
                silence.CancelAfter(SilenceTimeout);
            }

            _failures = 0;
            return Cycle.Ended;
        }
        catch (HttpRequestException ex) when (ex.HttpRequestError == HttpRequestError.VersionNegotiationError)
        {
            return Cycle.Fallback;
        }
        catch (HttpRequestException ex) when (ex.HttpRequestError == HttpRequestError.SecureConnectionError
                                              && versionPolicy == HttpVersionPolicy.RequestVersionExact
                                              && !cancellationToken.IsCancellationRequested)
        {
            return new Cycle(CycleKind.SecureFailure);
        }
        catch (Exception ex) when (IsTransport(ex, cancellationToken))
        {
            return Cycle.Failed(ControlPlaneChannel.Transport);
        }
    }

    // Uzun yoklama: 200 → satırlar gelen sırayla işlenir, 204 → yeniden istek. İşlenen revizyondan sonra since,
    // uygulanmasa da (ret, yok sayma, 404) o revizyondur; aksi halde sunucu aynı revizyonu hemen yeniden döndürür ve döngü
    // boşa döner. identity_since de aynı kuralla işlenen satırın neslidir. Taşıma hatasında döngü biter ve yeniden
    // bağlanma ikisini uygulanan değerlerden kurar: satır yeniden gelir ve yeniden çekilir. Kimlik kümesinin bekleyen
    // nesli her turun başında denenir.
    private async Task<Cycle> PollAsync(DateTimeOffset until, CancellationToken cancellationToken)
    {
        var since = Since(_applied(), _environment);
        var identitySince = _identity?.Since;
        while (true)
        {
            if (await RetryIdentityAsync(cancellationToken).ConfigureAwait(false) is { } retryEnd)
            {
                return retryEnd;
            }

            var step = await PollOnceAsync(since, identitySince, until, cancellationToken).ConfigureAwait(false);
            if (step.End is { } stepEnd)
            {
                return stepEnd;
            }

            Connected(PollTransport, cancellationToken);
            foreach (var line in step.Lines ?? [])
            {
                if (await HandleLineAsync(line, cancellationToken).ConfigureAwait(false) is { } end)
                {
                    return end;
                }

                since = line.Revision ?? since;
                if (_identity is not null)
                {
                    identitySince = line.Generation ?? identitySince;
                }
            }

            _failures = 0;
            if (_timeProvider.GetUtcNow() >= until)
            {
                return Cycle.RetryEvents;
            }
        }
    }

    // Tek yoklama. İsteğin süresi 45 sn'dir, ama olay akışının yeniden deneneceği anı aşmaz; o an gelince bekleyen
    // yoklama hata sayılmadan bırakılır.
    private async Task<PollStep> PollOnceAsync(
        long since, long? identitySince, DateTimeOffset until, CancellationToken cancellationToken)
    {
        var remaining = until - _timeProvider.GetUtcNow();
        if (remaining <= TimeSpan.Zero)
        {
            return new PollStep(null, Cycle.RetryEvents);
        }

        using var timeout = new CancellationTokenSource(
            remaining < PollRequestTimeout ? remaining : PollRequestTimeout, _timeProvider);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
        try
        {
            var path = SyncProtocol.PollPath + "?since=" + Invariant(since) + IdentitySinceQuery(identitySince)
                + TracingQuery();
            using var response = await _channel.GetAsync(path, HttpVersionPolicy.RequestVersionOrLower, ndjson: true, linked.Token)
                .ConfigureAwait(false);
            switch (response.StatusCode)
            {
                case HttpStatusCode.NoContent:
                    return default;
                case HttpStatusCode.OK:
                    var reader = new NdjsonReader(
                        await response.Content.ReadAsStreamAsync(linked.Token).ConfigureAwait(false));
                    var lines = new List<SyncLine>(MaxPollLines);
                    while (lines.Count < MaxPollLines
                           && await reader.ReadLineAsync(linked.Token).ConfigureAwait(false) is { } line)
                    {
                        lines.Add(ParseEvent(line.Span));
                    }

                    return lines.Count > 0
                        ? new PollStep(lines, null)
                        : throw new InvalidDataException("The poll response has no event line.");
                default:
                    return new PollStep(null, await StatusCycleAsync(response, linked.Token).ConfigureAwait(false));
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested
                                                 && ((timeout.IsCancellationRequested && remaining < PollRequestTimeout)
                                                     || _timeProvider.GetUtcNow() >= until))
        {
            // Asıl ölçüt kalan süreyle sınırlanmış sürenin dolmasıdır, saatin değeri değil: Linux'ta zamanlayıcı erken
            // çalabilir ve saat until'den hemen önceyi gösterir; bu sahte bir taşıma hatası olmamalıdır. Kalan süre 45 sn
            // ya da daha uzunken sürenin aşılması, saat until'e ulaşmadıysa taşıma hatasıdır.
            return new PollStep(null, Cycle.RetryEvents);
        }
        catch (Exception ex) when (IsTransport(ex, cancellationToken))
        {
            return new PollStep(null, Cycle.Failed(ControlPlaneChannel.Transport));
        }
    }

    // 200 dışı yanıt: kimlik yanıtı durdurur, 400 http2_required uzun yoklamaya geçirir, diğerleri server_error'dur.
    private static async Task<Cycle> StatusCycleAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        var status = (int)response.StatusCode;
        var code = await ControlPlaneChannel.ReadErrorCodeAsync(response, cancellationToken).ConfigureAwait(false);
        if (StopFor(status, code) is { } stop)
        {
            return Cycle.Stopped(stop);
        }

        return status == (int)HttpStatusCode.BadRequest
               && string.Equals(code, SyncErrorCodes.Http2Required, StringComparison.Ordinal)
            ? Cycle.Fallback
            : Cycle.Failed(ControlPlaneChannel.ServerError);
    }

    private static Cycle? End(RevisionResult result) => result.Outcome switch
    {
        RevisionOutcome.Failed => Cycle.Failed(result.Reason!),
        RevisionOutcome.Stopped => Cycle.Stopped(result.Stop!.Value),
        _ => null,
    };

    private static Cycle? End(IdentityResult result) => result.Outcome switch
    {
        IdentityOutcome.Transport => Cycle.Failed(ControlPlaneChannel.Transport),
        IdentityOutcome.Stopped => Cycle.Stopped(result.Stop!.Value),
        _ => null,
    };

    private static string IdentitySinceQuery(long? identitySince) =>
        identitySince is { } value ? "&" + SyncProtocol.IdentitySinceKey + "=" + Invariant(value) : "";

    // Port verilmediyse parametre yoktur: CP o Worker'a tracing satırı yazmaz.
    private string TracingQuery() =>
        _tracing is null ? "" : "&" + SyncProtocol.TracingIdKey + "=" + Invariant(TracingId);

    // Tek satır: izleme komutu (port verildiyse), kimlik nesli (port verildiyse), revizyon; ardından kimlik kümesinin
    // bekleyen nesli (kalp atışında da). Çekme hatası akışı kapatmaz; yalnız taşıma hatası ve kimlik yanıtı döngüyü bitirir.
    private async Task<Cycle?> HandleLineAsync(SyncLine line, CancellationToken cancellationToken)
    {
        if (_tracing is not null && line.Tracing is { } command)
        {
            // Agent süreyi yorumlamaz; bitişi Gateway kendi saatiyle hesaplar (K-036 (e)). Port senkron ve istisnasızdır;
            // sözleşme dışı istisna döngü hatasıdır (K-026). Belirteç sonraki isteğe yazılır.
            _tracing.Apply(command);
            Volatile.Write(ref _tracingId, command.Id);
        }

        if (_identity is not null && line.Generation is { } generation
            && End(await _identity.HandleAsync(generation, cancellationToken).ConfigureAwait(false)) is { } identityEnd)
        {
            return identityEnd;
        }

        if (line.Revision is { } revision
            && End(await HandleRevisionAsync(revision, cancellationToken).ConfigureAwait(false)) is { } revisionEnd)
        {
            return revisionEnd;
        }

        return await RetryIdentityAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task<Cycle?> RetryIdentityAsync(CancellationToken cancellationToken) =>
        _identity is null ? null : End(await _identity.RetryIfDueAsync(cancellationToken).ConfigureAwait(false));

    // Bozuk satır, yarım satır ya da satır sınırı aşımı da yeniden bağlanmayla düzelen taşıma hatası sayılır.
    private static bool IsTransport(Exception exception, CancellationToken cancellationToken) =>
        exception is InvalidDataException or JsonException
        || ControlPlaneChannel.IsTransport(exception, cancellationToken);

    private static string Invariant(long value) => value.ToString(CultureInfo.InvariantCulture);

    private void Reject(long revision, string code)
    {
        Volatile.Write(ref _rejected, new RejectedRevision(revision, code));
        _events.RevisionRejected(revision, code);
        _reportNow();
    }

    // Etkinleşen içerik yazılamazsa trafik yeni revizyonla sürer ve önceki dosya değişmez (yazım atomiktir). Sonraki
    // açılış önceki dosyayı etkinleştirir; CP erişilemezse Gateway eski revizyonla açılır. Bu sessiz kalmamalı: olay
    // işletmeciye bildirir. İstisna metni yol içerebilir, olaya yalnız sabit neden kodu gider.
    private void Persist(ReadOnlyMemory<byte> compressed)
    {
        try
        {
            _store.WriteSnapshot(compressed.Span);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or MasterKeyException)
        {
            _events.LocalStateWriteFailed(AgentStateStore.ReasonSnapshot);
        }
    }

    // Bağlantı, dönemin belirteci iptal edilmemişse ve dönemi durduran yazımla aynı kilitte bildirilir. Durmuş dönemde
    // (geç dönen olay akışı ya da yoklama yanıtı) gösterge 1 olmaz, olay üretilmez ve döngü iptal istisnasıyla çıkar.
    private void Connected(string transport, CancellationToken cancellationToken)
    {
        if (!_connection.TryConnect(cancellationToken, transport))
        {
            throw new OperationCanceledException(cancellationToken);
        }
    }

    private enum CycleKind
    {
        /// <summary>Sunucu akışı normal biçimde tamamladı.</summary>
        Ended,

        /// <summary>Taşıma ya da sunucu hatası; geri çekilmeyle yeniden denenir.</summary>
        Failed,

        /// <summary>HTTP/2 kullanılamıyor; uzun yoklamaya geçilir.</summary>
        Fallback,

        /// <summary>Uzun yoklama süresi doldu; olay akışı yeniden denenir.</summary>
        RetryEvents,

        /// <summary>Kimlik yanıtı.</summary>
        Stopped,

        /// <summary>HTTP/2 isteğinde TLS kurulamadı; istek 1.1'e inebilir olarak yinelenir.</summary>
        SecureFailure,
    }

    private readonly record struct Cycle(CycleKind Kind, string? Reason = null, RenewalStop? Stop = null)
    {
        internal static Cycle Ended => new(CycleKind.Ended);

        internal static Cycle Fallback => new(CycleKind.Fallback);

        internal static Cycle RetryEvents => new(CycleKind.RetryEvents);

        internal static Cycle Failed(string reason) => new(CycleKind.Failed, reason);

        internal static Cycle Stopped(RenewalStop stop) => new(CycleKind.Stopped, Stop: stop);
    }

    // Tek yoklamanın sonucu: End doluysa döngü biter; değilse Lines (200, gelen sırayla) ya da hiçbiri (204).
    private readonly record struct PollStep(List<SyncLine>? Lines, Cycle? End);
}

/// <summary>
/// Bir olay satırının işlenecek değeri: <c>revision</c> olayında <see cref="Revision"/>, <c>identity</c> olayında
/// <see cref="Generation"/>, <c>tracing</c> olayında <see cref="Tracing"/>; diğer satırlarda üçü de null'dır.
/// </summary>
internal readonly record struct SyncLine(long? Revision, long? Generation, TracingCommand? Tracing = null);

/// <summary>Son reddedilen revizyon ve ret kodu.</summary>
internal sealed record RejectedRevision(long Revision, string Code);

/// <summary>Bir revizyon olayının sonucu.</summary>
internal enum RevisionOutcome
{
    Applied,
    Unchanged,
    Rejected,

    /// <summary>Revizyon uygulanan ya da son reddedilen revizyondur; çekilmedi.</summary>
    Ignored,

    /// <summary>404 <c>revision_not_found</c>; sonraki olay beklenir.</summary>
    NotFound,

    /// <summary>Taşıma hatası; <see cref="RevisionResult.Reason"/> doludur.</summary>
    Failed,

    /// <summary>Kimlik yanıtı; <see cref="RevisionResult.Stop"/> doludur.</summary>
    Stopped,
}

/// <summary>Revizyon olayının sonucu, hata nedeni ya da durma nedeni.</summary>
internal readonly record struct RevisionResult(RevisionOutcome Outcome, string? Reason = null, RenewalStop? Stop = null);
