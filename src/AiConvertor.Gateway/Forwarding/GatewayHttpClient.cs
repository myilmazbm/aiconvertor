using System.Collections.Concurrent;
using AiConvertor.Core.Outbound;
using AiConvertor.Gateway.Snapshots;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// Upstream bağlantı profilinin anahtarı (FR-2.7). Eşitlik değer eşitliğidir: aynı seçenekli ve
/// <see cref="DedicatedProxyId"/>'si null upstream'ler genel havuzu, yani tek handler'ı paylaşır. <c>pool: dedicated</c>
/// proxy'nin anahtarı proxy kimliğini taşır ve başka proxy'yle paylaşılmaz.
/// </summary>
/// <param name="Options">Outbound Guard handler'ının seçenekleri.</param>
/// <param name="DedicatedProxyId">Özel havuzlu proxy'nin kimliği; genel havuzda null.</param>
internal readonly record struct HttpClientKey(OutboundHandlerOptions Options, string? DedicatedProxyId)
{
    /// <summary><c>connection</c>'sız upstream'in anahtarı: varsayılan seçenekler, genel havuz.</summary>
    public static HttpClientKey Default { get; } = new(OutboundHandlerOptions.Default, null);
}

/// <summary>
/// <see cref="GatewayHttpClient.Acquire"/> ile alınan istemci kirası. Kira sürerken invoker kapatılmaz; iletim (yanıt
/// gövdesi dahil) bitince tam bir kez dispose edilir. Değer tipidir; istek yolunda ayırma yapmaz.
/// </summary>
internal readonly struct ClientLease : IDisposable
{
    private readonly GatewayHttpClient.Entry? _entry;

    internal ClientLease(HttpMessageInvoker invoker, GatewayHttpClient.Entry? entry)
    {
        Invoker = invoker;
        _entry = entry;
    }

    public HttpMessageInvoker Invoker { get; }

    /// <summary>Uçuş sayacını azaltır; varsayılan anahtarın kirasında bir şey yapmaz.</summary>
    public void Dispose() => _entry?.Release();
}

/// <summary>
/// Trafik hattının upstream istemci önbelleği (MR-15, FR-2.7). Her bağlantı profili (<see cref="HttpClientKey"/>) için
/// Outbound Guard handler'lı tek bir invoker kurulur: DNS sonrası IP denetimi, denetlenen IP'ye bağlantı; proxy ve
/// sıkıştırma çözme kapalı; yönlendirmenin izlendiği origin'ler sınırlı. YARP'ın varsayılan istemci fabrikası bu yüzden
/// kullanılmaz. Yönlendirmenin kuralı:
/// Varsayılan aynı origin'dir; redirect_origins yazılan origin'leri ekler (K-041).
/// </summary>
/// <remarks>
/// <para>Varsayılan anahtarın invoker'ı (<see cref="Invoker"/>) kurucuda kurulur, hiç emekli olmaz ve sayılmaz.</para>
/// <para>
/// Etkin snapshot'ın upstream'lerinde kullanılmayan profilin girdisi takastan sonra emekli işaretlenir. Süpürme dakikada
/// bir çalışır; en az 1 dk önce emekli olmuş ve uçuşta isteği olmayan girdi kapatılır ve invoker'ı dispose edilir.
/// Uçuş sayacı kapanışta negatif bir değere çekilir ve kiralama yalnız sayaç negatif değilken artırır: dispose edilmiş bir
/// invoker hiçbir zaman kiralanmaz, uçuştaki isteğin invoker'ı kapatılmaz.
/// </para>
/// </remarks>
internal sealed class GatewayHttpClient : ISnapshotObserver, IDisposable
{
    /// <summary>Süpürme zamanlayıcısının dönemi.</summary>
    internal static readonly TimeSpan SweepInterval = TimeSpan.FromMinutes(1);

    /// <summary>Emekli girdinin kapatılabilmesi için emeklilikten sonra geçmesi gereken en az süre.</summary>
    internal static readonly TimeSpan RetirementDelay = TimeSpan.FromMinutes(1);

    // Kapatılmış girdinin uçuş sayacı. Kapanıştan sonra gelen azaltmalar (yalnız Dispose'da kapatılan girdilerde olur)
    // değeri negatif tutar.
    private const int Closed = int.MinValue / 2;

    private readonly OutboundGuard _guard;
    private readonly TimeProvider _timeProvider;
    private readonly ConcurrentDictionary<HttpClientKey, Entry> _entries = new();

    // Emeklilik işaretleri, canlı küme ve kapanış bu kilitle sıralanır. İstek yolu kilide yalnız yeni bir girdi
    // eklediğinde dokunur.
    private readonly Lock _lock = new();
    private readonly ITimer _sweepTimer;
    private HashSet<HttpClientKey> _live = [];
    private bool _disposed;
    private int _handlersCreated;

    public GatewayHttpClient(OutboundGuard guard, TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(guard);
        ArgumentNullException.ThrowIfNull(timeProvider);
        _guard = guard;
        _timeProvider = timeProvider;
        Invoker = new HttpMessageInvoker(new RequestBodyHandler(guard.CreateHandler(OutboundHandlerOptions.Default)),
            disposeHandler: true);

        // Tekil, ilk çözüldüğü isteğin yürütme bağlamında kurulabilir; zamanlayıcı o bağlamı süreç boyunca tutmasın.
        var restoreFlow = !ExecutionContext.IsFlowSuppressed();
        if (restoreFlow)
        {
            ExecutionContext.SuppressFlow();
        }

        try
        {
            _sweepTimer = timeProvider.CreateTimer(static state => ((GatewayHttpClient)state!).Sweep(), this,
                SweepInterval, SweepInterval);
        }
        finally
        {
            if (restoreFlow)
            {
                ExecutionContext.RestoreFlow();
            }
        }
    }

    /// <summary>Varsayılan anahtarın (<see cref="HttpClientKey.Default"/>) invoker'ı.</summary>
    public HttpMessageInvoker Invoker { get; }

    /// <summary>Önbellekteki girdi sayısı; varsayılan anahtar sayılmaz. Yalnız testler.</summary>
    internal int EntryCount => _entries.Count;

    /// <summary>Girdiler için kurulan handler sayısı; varsayılan invoker sayılmaz. Yalnız testler.</summary>
    internal int HandlersCreated => Volatile.Read(ref _handlersCreated);

    /// <summary>
    /// Anahtarın invoker'ını kiralar; girdi yoksa kurar. Handler ilk kiralamada, bir kez kurulur. Kira iletim bitince
    /// dispose edilmelidir. Varsayılan anahtarda <see cref="Invoker"/> döner ve sayım yapılmaz.
    /// </summary>
    /// <exception cref="ArgumentException">Anahtarın seçenekleri yok (<c>default</c> anahtar).</exception>
    /// <exception cref="ObjectDisposedException">İstemci dispose edilmiş ve yeni girdi gerekiyor.</exception>
    public ClientLease Acquire(in HttpClientKey key)
    {
        if (key.Options is null)
        {
            throw new ArgumentException("Client key has no handler options.", nameof(key));
        }

        if (key.Equals(HttpClientKey.Default))
        {
            return new ClientLease(Invoker, null);
        }

        while (true)
        {
            if (!_entries.TryGetValue(key, out var entry))
            {
                entry = Add(key);
            }

            if (entry.TryEnter())
            {
                try
                {
                    return new ClientLease(entry.Invoker.Value, entry);
                }
                catch
                {
                    // Handler kurulamadı (Lazy istisnayı saklar); sayaç geri alınır.
                    entry.Release();
                    throw;
                }
            }

            // Girdi kapatılmış: yalnız bu nesne çıkarılır, yerine eklenmiş yeni girdi korunur.
            _entries.TryRemove(KeyValuePair.Create(key, entry));
        }
    }

    /// <summary>
    /// Etkin snapshot'ın upstream'lerinin <see cref="Upstreams.UpstreamRuntime.ClientKey"/> ve
    /// <see cref="Upstreams.UpstreamRuntime.ProbeClientKey"/> değerleri canlı kümedir. Kümede olmayan girdi emekli
    /// işaretlenir (zaten emekliyse işaret anı değişmez); kümeye geri dönen girdinin işareti kalkar.
    /// </summary>
    public void OnSwapped(CompiledSnapshot current)
    {
        ArgumentNullException.ThrowIfNull(current);

        var live = new HashSet<HttpClientKey>();
        foreach (var upstream in current.Upstreams)
        {
            live.Add(upstream.ClientKey);
            live.Add(upstream.ProbeClientKey);
        }

        // Zaman kilitten önce okunur: kilit altında dış koda çağrı yapılmaz.
        var now = _timeProvider.GetUtcNow();
        lock (_lock)
        {
            _live = live;
            foreach (var (key, entry) in _entries)
            {
                if (live.Contains(key))
                {
                    entry.RetiredAt = null;
                }
                else
                {
                    entry.RetiredAt ??= now;
                }
            }
        }
    }

    /// <summary>Zamanlayıcıyı durdurur ve tüm invoker'ları kapatır. Birden çok çağrı zararsızdır.</summary>
    public void Dispose()
    {
        List<Entry> closed = [];
        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            foreach (var (key, entry) in _entries)
            {
                entry.ForceClose();
                _entries.TryRemove(KeyValuePair.Create(key, entry));
                closed.Add(entry);
            }
        }

        _sweepTimer.Dispose();
        foreach (var entry in closed)
        {
            entry.DisposeInvoker();
        }

        Invoker.Dispose();
    }

    private Entry Add(HttpClientKey key)
    {
        // Yarışı kaybeden aday atılır; handler'ı Lazy içinde olduğu için kurulmamıştır.
        var candidate = new Entry(this, key.Options);
        var entry = _entries.GetOrAdd(key, candidate);
        if (!ReferenceEquals(entry, candidate))
        {
            return entry;
        }

        var now = _timeProvider.GetUtcNow();
        lock (_lock)
        {
            if (_disposed)
            {
                entry.ForceClose();
                _entries.TryRemove(KeyValuePair.Create(key, entry));
                throw new ObjectDisposedException(nameof(GatewayHttpClient));
            }

            // Eski revizyonla geç gelen istek, etkin snapshot'ta olmayan profili süresiz tutmasın.
            if (!_live.Contains(key))
            {
                entry.RetiredAt = now;
            }
        }

        return entry;
    }

    private HttpMessageInvoker CreateInvoker(OutboundHandlerOptions options)
    {
        var invoker = new HttpMessageInvoker(new RequestBodyHandler(_guard.CreateHandler(options)), disposeHandler: true);
        Interlocked.Increment(ref _handlersCreated);
        return invoker;
    }

    private void Sweep()
    {
        List<Entry>? closed = null;
        var now = _timeProvider.GetUtcNow();
        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            foreach (var (key, entry) in _entries)
            {
                // Uçuşta istek varsa kapanış bir sonraki tura kalır.
                if (entry.RetiredAt is { } retiredAt && now - retiredAt >= RetirementDelay && entry.TryClose())
                {
                    _entries.TryRemove(KeyValuePair.Create(key, entry));
                    (closed ??= []).Add(entry);
                }
            }
        }

        if (closed is not null)
        {
            foreach (var entry in closed)
            {
                entry.DisposeInvoker();
            }
        }
    }

    /// <summary>Önbellek girdisi: tembel kurulan invoker, uçuş sayacı ve emeklilik anı.</summary>
    internal sealed class Entry
    {
        private int _inFlight;

        internal Entry(GatewayHttpClient owner, OutboundHandlerOptions options)
        {
            Invoker = new Lazy<HttpMessageInvoker>(() => owner.CreateInvoker(options),
                LazyThreadSafetyMode.ExecutionAndPublication);
        }

        internal Lazy<HttpMessageInvoker> Invoker { get; }

        /// <summary>Emekli olduğu an; canlıysa null. Yalnız istemcinin kilidi altında okunur ve yazılır.</summary>
        internal DateTimeOffset? RetiredAt { get; set; }

        /// <summary>Sayaç negatif değilse artırır; kapatılmış girdide false döner.</summary>
        internal bool TryEnter()
        {
            var current = Volatile.Read(ref _inFlight);
            while (current >= 0)
            {
                var observed = Interlocked.CompareExchange(ref _inFlight, current + 1, current);
                if (observed == current)
                {
                    return true;
                }

                current = observed;
            }

            return false;
        }

        internal void Release() => Interlocked.Decrement(ref _inFlight);

        /// <summary>Uçuşta istek yoksa girdiyi kapatır.</summary>
        internal bool TryClose() => Interlocked.CompareExchange(ref _inFlight, Closed, 0) == 0;

        /// <summary>Uçuştaki istekleri beklemeden kapatır; yalnız istemci dispose edilirken.</summary>
        internal void ForceClose() => Interlocked.Exchange(ref _inFlight, Closed);

        internal void DisposeInvoker()
        {
            // Handler yalnız kira tutulurken kurulur: süpürmenin kapattığı girdide kurulum sürmüyordur. Kurulamamış
            // handler'ın (saklanan istisna) kapatılacak bir şeyi yoktur.
            if (Invoker.IsValueCreated)
            {
                Invoker.Value.Dispose();
            }
        }
    }
}
