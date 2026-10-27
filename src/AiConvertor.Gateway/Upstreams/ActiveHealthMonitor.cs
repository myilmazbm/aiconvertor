using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using AiConvertor.Gateway.Forwarding;
using AiConvertor.Gateway.Snapshots;
using Microsoft.Extensions.Logging;

namespace AiConvertor.Gateway.Upstreams;

/// <summary>
/// Aktif health check (FR-2.5): aktif sağlığı açık her upstream'in primary ve failover_only hedeflerini periyodik bir GET
/// ile yoklar ve sonucu <see cref="TargetState.SetActiveHealth"/> ile hedef durumuna işler. Hedef başına bir yoklama
/// döngüsü vardır; döngü <see cref="TargetState"/> başvurusuyla anahtarlanır ve her takastan sonra etkin snapshot'la
/// uzlaştırılır. Yoklamalar upstream'in yönlendirme izlemeyen bağlantı profiliyle
/// (<see cref="UpstreamRuntime.ProbeClientKey"/>), dolayısıyla Outbound Guard'dan geçerek ve HTTP/1.1 ile yapılır.
/// </summary>
/// <remarks>
/// <para>
/// Takvim <see cref="TimeProvider"/> zamanlayıcısıdır: ilk yoklama döngü kurulduktan bir aralık sonradır; önceki yoklama
/// sürerken gelen tik atlanır ve sayılmaz. 2xx başarıdır; başka durum (3xx dahil), istisna ve zaman aşımı
/// başarısızlıktır. Aktif sağlık pasif dışlama tavanına tabi değildir.
/// </para>
/// <para>
/// Kapatılan döngünün zamanlayıcısı durur, uçuştaki yoklaması iptal edilir; kapanıştan sonra biten yoklamanın sonucu
/// işlenmez ve sayılmaz.
/// </para>
/// </remarks>
internal sealed partial class ActiveHealthMonitor : ISnapshotObserver, IDisposable
{
    /// <summary>Yoklama isteğinin tek başlığının değeri.</summary>
    internal const string UserAgent = "AiConvertor-HealthCheck";

    // Zaman aşımı, kapanıştaki iptalle karışmasın diye iptal istisnasının değil bu tipin adıyla loglanır.
    private static readonly string TimeoutReason = typeof(TimeoutException).FullName!;

    // Doğrulanmış girdide oluşmaz; kurulamayan yoklama URL'si her yoklamada başarısızlıktır (fail-closed).
    private static readonly string InvalidUriReason = typeof(UriFormatException).FullName!;

    private static readonly TimerCallback Tick = static state => ((ProbeLoop)state!).OnTick();

    private readonly GatewayHttpClient _clients;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<ActiveHealthMonitor> _logger;

    // Tamamlanan yoklama sayaçları (test kancaları). Hedefin döngüsü oldukça tutulur; döngü yeniden kurulunca korunur.
    private readonly ConcurrentDictionary<(string ProxyId, string Url), ProbeCounter> _counters = new();

    // Döngü tablosu ve kapanış bu kilitle sıralanır. Yoklamalar bu kilide dokunmaz.
    private readonly Lock _lock = new();
    private Dictionary<TargetState, ProbeLoop> _loops = new(ReferenceEqualityComparer.Instance);
    private bool _disposed;

    private long _completedProbes;

    // Her tamamlanan yoklamada yenisiyle değiştirilip tamamlanan tek sinyal (SnapshotHolder deseni).
    private TaskCompletionSource _completed = NewSignal();

    public ActiveHealthMonitor(GatewayHttpClient clients, TimeProvider timeProvider, ILogger<ActiveHealthMonitor> logger)
    {
        ArgumentNullException.ThrowIfNull(clients);
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentNullException.ThrowIfNull(logger);
        _clients = clients;
        _timeProvider = timeProvider;
        _logger = logger;
    }

    /// <summary>Tüm hedeflerde tamamlanan (sonucu işlenen) yoklama sayısı. Yalnız testler.</summary>
    internal long CompletedProbes => Interlocked.Read(ref _completedProbes);

    /// <summary>
    /// Hedefin tamamlanan yoklama sayısı; <paramref name="url"/>'nin sondaki '/' karakterleri kırpılır. Döngüsü olmayan
    /// hedefte 0'dır. Yalnız testler.
    /// </summary>
    internal long CompletedProbesFor(string proxyId, string url)
    {
        ArgumentNullException.ThrowIfNull(proxyId);
        ArgumentNullException.ThrowIfNull(url);
        return _counters.TryGetValue((proxyId, url.TrimEnd('/')), out var counter)
            ? Interlocked.Read(ref counter.Value)
            : 0;
    }

    /// <summary><see cref="CompletedProbes"/> en az <paramref name="count"/> olunca tamamlanır. Yalnız testler.</summary>
    internal Task WaitForCompletedProbesAsync(long count, CancellationToken cancellationToken) =>
        WaitAsync(() => CompletedProbes >= count, cancellationToken);

    /// <summary>Hedefin tamamlanan yoklama sayısı en az <paramref name="count"/> olunca tamamlanır. Yalnız testler.</summary>
    internal Task WaitForCompletedProbesAsync(string proxyId, string url, long count,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(proxyId);
        ArgumentNullException.ThrowIfNull(url);
        return WaitAsync(() => CompletedProbesFor(proxyId, url) >= count, cancellationToken);
    }

    /// <summary>
    /// Döngüleri etkin snapshot'ın hedefleriyle (primary ve failover_only; aynı durum nesnesi tek döngü) uzlaştırır:
    /// <list type="bullet">
    /// <item>Aynı durum nesnesi, eşit ayar ve eşit istemci anahtarı: döngü, sayaçları ve takvimi korunur.</item>
    /// <item>Ayar ya da anahtar farklı: eski döngü kapatılır, yenisi kurulur; sayaçlar sıfırlanır, sağlık bayrağı
    /// korunur.</item>
    /// <item>Aktif sağlığı kaldırılan hedefin döngüsü kapatılır ve hedef sağlıklı sayılır.</item>
    /// <item>Etkin snapshot'ta olmayan hedefin döngüsü kapatılır.</item>
    /// </list>
    /// </summary>
    public void OnSwapped(CompiledSnapshot current)
    {
        ArgumentNullException.ThrowIfNull(current);

        List<ProbeLoop> started = [];
        List<ProbeLoop> closed = [];
        List<TargetState> released = [];
        Dictionary<TargetState, ProbeLoop> previous;
        var next = new Dictionary<TargetState, ProbeLoop>(ReferenceEqualityComparer.Instance);
        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            previous = _loops;
            foreach (var upstream in current.Upstreams)
            {
                for (var i = 0; i < upstream.Primaries.Count; i++)
                {
                    Reconcile(upstream, upstream.Destinations[i], upstream.Primaries[i]);
                }

                foreach (var (url, state) in upstream.Failovers)
                {
                    Reconcile(upstream, url, state);
                }
            }

            closed.AddRange(previous.Values);
            _loops = next;

            var live = new HashSet<(string ProxyId, string Url)>();
            foreach (var loop in next.Values)
            {
                live.Add((loop.ProxyId, loop.Url));
            }

            foreach (var pair in _counters)
            {
                if (!live.Contains(pair.Key))
                {
                    _counters.TryRemove(pair);
                }
            }
        }

        // Kilit dışında: iptal geri çağrıları dış kodu çalıştırır. Eski döngü kapanmadan yeni döngü başlamaz ve sağlık
        // bayrağı kapanıştan sonra geri alınır; kapatılan döngünün geç biten yoklaması bayrağı değiştiremez.
        foreach (var loop in closed)
        {
            loop.Close();
        }

        foreach (var state in released)
        {
            state.SetActiveHealth(true);
        }

        if (started.Count > 0)
        {
            StartAll(started);
        }

        // Kilit altında çağrılır. Aynı durum nesnesi (yinelenen URL) ikinci kez işlenmez.
        void Reconcile(UpstreamRuntime upstream, string url, TargetState state)
        {
            if (next.ContainsKey(state))
            {
                return;
            }

            previous.Remove(state, out var existing);
            if (upstream.ActiveHealth is not { } settings)
            {
                if (existing is not null)
                {
                    closed.Add(existing);
                    released.Add(state);
                }

                return;
            }

            if (existing is not null && existing.Settings == settings && existing.ClientKey == upstream.ProbeClientKey)
            {
                next.Add(state, existing);
                return;
            }

            if (existing is not null)
            {
                closed.Add(existing);
            }

            var counter = _counters.GetOrAdd((upstream.ProxyId, url), static _ => new ProbeCounter());
            var loop = new ProbeLoop(this, state, upstream.ProxyId, url, settings, upstream.ProbeClientKey, counter);
            next.Add(state, loop);
            started.Add(loop);
        }
    }

    /// <summary>Tüm döngüleri kapatır; sonraki takaslar yok sayılır. Birden çok çağrı zararsızdır.</summary>
    public void Dispose()
    {
        ProbeLoop[] loops;
        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            loops = [.. _loops.Values];
            _loops = new Dictionary<TargetState, ProbeLoop>(ReferenceEqualityComparer.Instance);
        }

        foreach (var loop in loops)
        {
            loop.Close();
        }
    }

    private static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private static void StartAll(List<ProbeLoop> loops)
    {
        // Zamanlayıcılar takası yapan bağlamı (ör. yükleme ya da istek etkinliği) süreç boyunca tutmasın.
        var restoreFlow = !ExecutionContext.IsFlowSuppressed();
        if (restoreFlow)
        {
            ExecutionContext.SuppressFlow();
        }

        try
        {
            foreach (var loop in loops)
            {
                loop.Start();
            }
        }
        finally
        {
            if (restoreFlow)
            {
                ExecutionContext.RestoreFlow();
            }
        }
    }

    private async Task<string?> SendProbeAsync(ProbeLoop loop, CancellationToken cancellationToken)
    {
        if (loop.ProbeUri is not { } uri)
        {
            return InvalidUriReason;
        }

        // Spec §4.4: sağlık istekleri daima HTTP/1.1'dir. Tek başlık User-Agent'tır; gövde, iletim başlıkları,
        // korelasyon ve traceparent yoktur.
        using var request = new HttpRequestMessage(HttpMethod.Get, uri)
        {
            Version = HttpVersion.Version11,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        request.Headers.TryAddWithoutValidation("User-Agent", UserAgent);

        using var lease = _clients.Acquire(loop.ClientKey);

        // Yanıt başlıkları gelince döner; gövde okunmadan kapatılır.
        using var response = await lease.Invoker.SendAsync(request, cancellationToken).ConfigureAwait(false);
        var status = (int)response.StatusCode;
        return status is >= 200 and <= 299 ? null : status.ToString(CultureInfo.InvariantCulture);
    }

    // Sıra: durum geçişi, döngünün serbest kalması, geçiş logu, başarısızlık logu, sayaçlar ve sinyal. Loglar ve sayaç
    // tamamlanma sinyalidir (host testleri Debug ve Warning kaydını bekler; T-M3-11). Döngü bu yüzden ilk sinyalden önce
    // serbest kalır: sinyali gören, yoklamanın tüm etkisini görür ve hemen ardından (loglayıcının içinden bile) gelen tik
    // atlanmaz.
    private void Complete(ProbeLoop loop, string? failure)
    {
        ProbeTransition transition;
        try
        {
            transition = loop.Apply(failure is null);
        }
        finally
        {
            loop.EndProbe();
        }

        switch (transition)
        {
            case ProbeTransition.Closed:
                return;
            case ProbeTransition.Unhealthy:
                LogUnhealthy(_logger, loop.Target, loop.ProxyId, loop.Settings.UnhealthyThreshold);
                break;
            case ProbeTransition.Healthy:
                LogHealthy(_logger, loop.Target, loop.ProxyId, loop.Settings.HealthyThreshold);
                break;
        }

        if (failure is not null)
        {
            LogProbeFailed(_logger, loop.Target, loop.ProxyId, failure);
        }

        Interlocked.Increment(ref loop.Counter.Value);
        Interlocked.Increment(ref _completedProbes);
        Interlocked.Exchange(ref _completed, NewSignal()).TrySetResult();
    }

    private async Task WaitAsync(Func<bool> condition, CancellationToken cancellationToken)
    {
        while (true)
        {
            // Sinyal koşuldan önce alınır: denetimden sonra biten yoklama bu sinyali tamamlar ve kaçırılmaz.
            var signal = Volatile.Read(ref _completed);
            if (condition())
            {
                return;
            }

            await signal.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    [LoggerMessage(Level = LogLevel.Warning,
        Message = "Upstream target {Target} of proxy {ProxyId} is unhealthy after {Failures} failed health checks.")]
    private static partial void LogUnhealthy(ILogger logger, string target, string proxyId, int failures);

    [LoggerMessage(Level = LogLevel.Information,
        Message = "Upstream target {Target} of proxy {ProxyId} is healthy again after {Successes} successful " +
            "health checks.")]
    private static partial void LogHealthy(ILogger logger, string target, string proxyId, int successes);

    [LoggerMessage(Level = LogLevel.Debug,
        Message = "Health check of upstream target {Target} of proxy {ProxyId} failed ({Reason}).")]
    private static partial void LogProbeFailed(ILogger logger, string target, string proxyId, string reason);

    private enum ProbeTransition
    {
        None,
        Unhealthy,
        Healthy,

        /// <summary>Döngü kapatılmış; sonuç işlenmez ve sayılmaz.</summary>
        Closed,
    }

    private sealed class ProbeCounter
    {
        public long Value;
    }

    /// <summary>
    /// Bir hedefin yoklama döngüsü: ayar, adres, istemci anahtarı, zamanlayıcı, ardışık sayaçlar ve kapanış. Aynı anda
    /// en çok bir yoklama sürer. Sonucun işlenmesi ile kapanış döngünün kilidiyle sıralanır.
    /// </summary>
    private sealed class ProbeLoop
    {
        private readonly ActiveHealthMonitor _owner;
        private readonly CancellationTokenSource _closing = new();

        // Kaynak dispose edildikten sonra da güvenle okunur; Token özelliği ise istisna verirdi.
        private readonly CancellationToken _closingToken;
        private readonly Lock _lock = new();
        private ITimer? _timer;
        private bool _closed;
        private int _inFlight;

        // Ardışık başarısızlıklar yalnız hedef sağlıklıyken, ardışık başarılar yalnız sağlıksızken sayılır.
        private int _failures;
        private int _successes;

        public ProbeLoop(ActiveHealthMonitor owner, TargetState state, string proxyId, string url,
            ResolvedActiveHealthCheck settings, HttpClientKey clientKey, ProbeCounter counter)
        {
            _owner = owner;
            _closingToken = _closing.Token;
            State = state;
            ProxyId = proxyId;
            Url = url;
            Settings = settings;
            ClientKey = clientKey;
            Counter = counter;

            // Yol dize olarak eklenir; göreli URI çözümü kullanılmaz. Doğrulanmış yol ('/' ile başlar, '//' ile
            // başlamaz) authority'yi değiştiremez; yoklama hedefin host'unda kalır.
            ProbeUri = Uri.TryCreate(url + settings.Path, UriKind.Absolute, out var probeUri) ? probeUri : null;

            // Loglarda yalnız authority yazılır (MR-11): hedefin yolu ve yoklamanın sorgusu yazılmaz.
            Target = Uri.TryCreate(url, UriKind.Absolute, out var target) ? target.Authority : string.Empty;
        }

        public TargetState State { get; }

        public string ProxyId { get; }

        /// <summary>Hedef URL'si; sondaki '/' karakterleri kırpılmıştır.</summary>
        public string Url { get; }

        /// <summary>Loglardaki hedef: URL'nin authority kısmı.</summary>
        public string Target { get; }

        public ResolvedActiveHealthCheck Settings { get; }

        public HttpClientKey ClientKey { get; }

        public ProbeCounter Counter { get; }

        /// <summary>Hedef URL'si + yoklama yolu; kurulamazsa null ve her yoklama başarısızdır (fail-closed).</summary>
        public Uri? ProbeUri { get; }

        public void Start()
        {
            lock (_lock)
            {
                // Takas ile Dispose yarışında kapatılmış döngü başlamaz.
                if (_closed)
                {
                    return;
                }

                _timer = _owner._timeProvider.CreateTimer(Tick, this, Settings.Interval, Settings.Interval);
            }
        }

        public void Close()
        {
            ITimer? timer;
            lock (_lock)
            {
                if (_closed)
                {
                    return;
                }

                _closed = true;
                timer = _timer;
                _timer = null;
            }

            timer?.Dispose();
            _closing.Cancel();
            _closing.Dispose();
        }

        public void OnTick()
        {
            // Önceki yoklama sürerken gelen tik atlanır ve sayılmaz.
            if (_closingToken.IsCancellationRequested || Interlocked.CompareExchange(ref _inFlight, 1, 0) != 0)
            {
                return;
            }

            // Zaman aşımı ilk await'ten önce, yoklamanın başladığı anda kurulur; sahte zamanda sayaç o andan işler.
            // Kapanış zaman aşımı kaynağını iptal eder; kapanmış döngüde kayıt geri çağrıyı hemen çalıştırır.
            var timeout = new CancellationTokenSource(Settings.Timeout, _owner._timeProvider);
            var closing = _closingToken.UnsafeRegister(
                static source => ((CancellationTokenSource)source!).Cancel(), timeout);
            _ = RunAsync(timeout, closing);
        }

        /// <summary>
        /// Yoklamanın sonucunu ardışık sayaçlara ve hedefin sağlık bayrağına işler; olan geçişi döndürür. Kapatılmış
        /// döngüde hiçbir şey değişmez.
        /// </summary>
        public ProbeTransition Apply(bool success)
        {
            lock (_lock)
            {
                if (_closed)
                {
                    return ProbeTransition.Closed;
                }

                if (success)
                {
                    _failures = 0;
                    if (State.IsActiveHealthy || ++_successes < Settings.HealthyThreshold)
                    {
                        return ProbeTransition.None;
                    }

                    _successes = 0;
                    State.SetActiveHealth(true);
                    return ProbeTransition.Healthy;
                }

                _successes = 0;
                if (!State.IsActiveHealthy || ++_failures < Settings.UnhealthyThreshold)
                {
                    return ProbeTransition.None;
                }

                _failures = 0;
                State.SetActiveHealth(false);
                return ProbeTransition.Unhealthy;
            }
        }

        /// <summary>Döngüyü sonraki tike açar; sonuç <see cref="Apply"/> ile işlendikten sonra, sinyallerden önce.</summary>
        public void EndProbe() => Volatile.Write(ref _inFlight, 0);

        private async Task RunAsync(CancellationTokenSource timeout, CancellationTokenRegistration closing)
        {
            string? failure;
            try
            {
                failure = await _owner.SendProbeAsync(this, timeout.Token).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                // İstisna mesajı yazılmaz: adres ya da yapılandırma değeri taşıyabilir (MR-11). Kapanıştaki iptal de
                // buraya düşer; sonucu Apply yok sayar.
                failure = timeout.IsCancellationRequested ? TimeoutReason : ex.GetType().FullName ?? ex.GetType().Name;
            }
            finally
            {
                // Kayıt önce bırakılır: kapanış geri çağrısı dispose edilmiş kaynağı iptal etmez.
                closing.Dispose();
                timeout.Dispose();
            }

            _owner.Complete(this, failure);
        }
    }
}
