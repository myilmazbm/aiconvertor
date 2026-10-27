using System.Collections.Concurrent;
using System.Text;
using AiConvertor.Core.Security;
using AiConvertor.Identity.Tokens;
using Microsoft.Extensions.Logging;

namespace AiConvertor.Policies.External;

/// <summary>Uzak JWKS kaynağı: URL ve güven paketi. Politika örneği başına bir kez kurulur; önbellek anahtarı hazırdır.</summary>
internal sealed class JwksSource
{
    public JwksSource(Uri url, CertificateBundle? truststore)
    {
        ArgumentNullException.ThrowIfNull(url);
        Url = url;
        Truststore = truststore;
        Key = url.AbsoluteUri + "\n" + truststore?.Identity;
    }

    public Uri Url { get; }

    public CertificateBundle? Truststore { get; }

    /// <summary>(<c>jwks_url</c>, truststore kimliği) çiftinin önbellek anahtarı.</summary>
    public string Key { get; }
}

/// <summary>Çağıran politikanın önbellek süreleri: <c>cache_seconds</c> ve <c>negative_cache_seconds</c>.</summary>
internal readonly record struct JwksTiming(TimeSpan Cache, TimeSpan Negative);

/// <summary>
/// Süreç geneli uzak JWKS önbelleği (MR-2; docs/politikalar.md "jwt → Uzak kip"). Girdiler revizyon takasını atlatır;
/// aynı kaynağı kullanan politikalar girdiyi paylaşır, tazelik kararını kendi süreleriyle verir.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>Girdi yalnız şunları tutar: son iyi küme ve çekim anı, son hata anı, uçuştaki çekim ve son kullanım sırası.</item>
/// <item>Çekim tek uçuşludur ve yalnız kendi toplam süresine (<see cref="FetchTimeout"/>) bağlıdır; hiçbir isteğin
/// belirtecine bağlanmaz. Bekleyenler kendi belirteçlerini uygular; çağıranın iptali hata sayılmaz.</item>
/// <item>En çok <see cref="MaxEntries"/> girdi tutulur; yeni girdi eklenirken doluysa son kullanımı en eski girdi çıkar.</item>
/// </list>
/// </remarks>
internal sealed partial class JwksCache
{
    internal const int MaxEntries = 256;

    /// <summary>Uzak çekimin toplam süresi (bağlantı, TLS, yanıt ve gövde).</summary>
    internal static readonly TimeSpan FetchTimeout = TimeSpan.FromSeconds(10);

    private readonly Func<JwksSource, CancellationToken, ValueTask<ExternalHttpResponse>> _fetch;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger _logger;
    private readonly ConcurrentDictionary<string, Entry> _entries = new(StringComparer.Ordinal);
    private readonly Lock _addLock = new();
    private readonly FailureLogThrottle _throttle;
    private long _useClock;

    internal JwksCache(ExternalHttpClient client, TimeProvider timeProvider, ILogger logger)
        : this((source, ct) => client.GetAsync(source.Url, source.Truststore, ExternalKeySet.MaxDocumentBytes,
            FetchTimeout, ct), timeProvider, logger)
    {
    }

    /// <param name="fetch">Çekici; testler sahte çekici verir.</param>
    internal JwksCache(Func<JwksSource, CancellationToken, ValueTask<ExternalHttpResponse>> fetch,
        TimeProvider timeProvider, ILogger logger)
    {
        ArgumentNullException.ThrowIfNull(fetch);
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentNullException.ThrowIfNull(logger);
        _fetch = fetch;
        _timeProvider = timeProvider;
        _logger = logger;
        _throttle = new FailureLogThrottle(timeProvider);
    }

    internal int EntryCount => _entries.Count;

    /// <summary>
    /// Kullanılacak anahtar kümesi; null ise küme alınamadı (401 ERR-407). <paramref name="missingKid"/> verilirse çağıran
    /// o kümede token'ın <c>kid</c>'ini bulamamıştır: yenileme yalnız son çekim <c>negative_cache_seconds</c>'tan eskiyse
    /// ve bu pencerede hata yoksa yapılır; yapılmazsa aynı küme döner (401 ERR-404).
    /// </summary>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal async ValueTask<ExternalKeySet?> GetAsync(JwksSource source, JwksTiming timing, string scopeKey,
        ExternalKeySet? missingKid, CancellationToken cancellationToken)
    {
        var entry = Touch(source);
        if (TryDecide(entry.State, _timeProvider.GetUtcNow(), timing, missingKid, out var keys))
        {
            return keys;
        }

        TaskCompletionSource? started = null;
        Task flight;
        lock (entry.Gate)
        {
            // Kilitsiz okumadan sonra bir çekim bitmiş olabilir: karar kilit içinde yinelenir.
            if (TryDecide(entry.State, _timeProvider.GetUtcNow(), timing, missingKid, out keys))
            {
                return keys;
            }

            if (entry.Flight is { } running)
            {
                flight = running;
            }
            else
            {
                started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                flight = entry.Flight = started.Task;
            }
        }

        if (started is not null)
        {
            // Çekim isteğin yürütme bağlamını (HttpContext, log kapsamı) taşımaz: paylaşılır ve istekten uzun yaşayabilir.
            using (ExecutionContext.SuppressFlow())
            {
                _ = Task.Run(() => FetchAsync(entry, source, scopeKey, started), CancellationToken.None);
            }
        }

        await flight.WaitAsync(cancellationToken).ConfigureAwait(false);
        return Usable(entry.State, _timeProvider.GetUtcNow(), timing);
    }

    // Çekim gerekmiyorsa true ve kullanılacak küme (null = yok). Aralıklar yarı açıktır: süre tam dolduğu anda geçmiştir.
    private static bool TryDecide(State state, DateTimeOffset now, JwksTiming timing, ExternalKeySet? missingKid,
        out ExternalKeySet? keys)
    {
        keys = Usable(state, now, timing);
        var inErrorWindow = state.ErrorAt is { } error && now - error < timing.Negative;
        if (missingKid is not null && ReferenceEquals(state.Set, missingKid))
        {
            return now - state.FetchedAt < timing.Negative || inErrorWindow;
        }

        return (state.Set is not null && now - state.FetchedAt < timing.Cache) || inErrorWindow;
    }

    // Son iyi küme çekiminden 2 × cache_seconds sonrasına dek kullanılır.
    private static ExternalKeySet? Usable(State state, DateTimeOffset now, JwksTiming timing) =>
        state.Set is not null && now - state.FetchedAt < timing.Cache * 2 ? state.Set : null;

    // Yanıtın küme olarak kabulü; değilse log nedeni.
    private static string? Evaluate(ExternalHttpResponse response, out ExternalKeySet? keys)
    {
        keys = null;
        return response.Failure switch
        {
            ExternalHttpFailure.Blocked => "blocked",
            ExternalHttpFailure.Connect => "connect",
            ExternalHttpFailure.Timeout => "timeout",
            ExternalHttpFailure.TooLarge => "too_large",
            _ when response.Status != 200 => "status",
            _ when !IsKeySetMediaType(response.MediaType) => "content_type",
            _ => ExternalKeySet.TryParse(response.Body.Span, out keys) ? null : "invalid",
        };
    }

    // Medya türü yalnız ASCII'de büyük/küçük harf duyarsızdır (6bG-5): karşılaştırma ASCII dışı harfi katlamaz; kural
    // OrdinalIgnoreCase'in katlama tablosuna bağlı kalmaz.
    private static bool IsKeySetMediaType(string? mediaType) =>
        mediaType is not null
        && (Ascii.EqualsIgnoreCase(mediaType, "application/json")
            || Ascii.EqualsIgnoreCase(mediaType, "application/jwk-set+json"));

    private Entry Touch(JwksSource source)
    {
        if (!_entries.TryGetValue(source.Key, out var entry))
        {
            lock (_addLock)
            {
                if (!_entries.TryGetValue(source.Key, out entry))
                {
                    if (_entries.Count >= MaxEntries)
                    {
                        // Ekleme ve çıkarma yalnız bu kilit altındadır; tarama yalnız yeni kaynak eklenirken yapılır.
                        _entries.TryRemove(_entries.MinBy(pair => Volatile.Read(ref pair.Value.LastUsed)).Key, out _);
                    }

                    entry = new Entry();
                    _entries[source.Key] = entry;
                }
            }
        }

        // Sıra yalnız değiştiğinde yazılır: tek kaynağın yoğun trafiği paylaşılan sayaca her istekte yazmaz.
        if (Volatile.Read(ref entry.LastUsed) != Volatile.Read(ref _useClock))
        {
            Volatile.Write(ref entry.LastUsed, Interlocked.Increment(ref _useClock));
        }

        return entry;
    }

    private async Task FetchAsync(Entry entry, JwksSource source, string scopeKey, TaskCompletionSource done)
    {
        try
        {
            ExternalKeySet? keys = null;
            string? reason;
            try
            {
                reason = Evaluate(await _fetch(source, CancellationToken.None).ConfigureAwait(false), out keys);
            }
            catch (Exception)
            {
                // Beklenmeyen hata (ör. kapanışta dispose edilmiş istemci) de fail-closed bir çekim hatasıdır.
                reason = "connect";
            }

            var now = _timeProvider.GetUtcNow();
            lock (entry.Gate)
            {
                entry.State = keys is not null ? new State(keys, now, null) : entry.State with { ErrorAt = now };
            }

            // Log bekleyenler bırakılmadan yazılır: bekleyen istek döndüğünde kayıt görünürdür.
            if (reason is not null && _throttle.ShouldLog(scopeKey, reason))
            {
                LogFetchFailed(_logger, scopeKey, reason);
            }
        }
        finally
        {
            // Bekleyenler her durumda bırakılır; sonraki bayat istek yeni çekim başlatabilir.
            lock (entry.Gate)
            {
                entry.Flight = null;
            }

            done.TrySetResult();
        }
    }

    // URL, token ve gövde yazılmaz.
    [LoggerMessage(EventId = 1, EventName = "ExternalKeySetFetchFailed", Level = LogLevel.Warning,
        Message = "External key set could not be fetched for policy scope {ScopeKey}; reason: {Reason}.")]
    private static partial void LogFetchFailed(ILogger logger, string scopeKey, string reason);

    private sealed record State(ExternalKeySet? Set, DateTimeOffset FetchedAt, DateTimeOffset? ErrorAt)
    {
        public static State Empty { get; } = new(null, DateTimeOffset.MinValue, null);
    }

    private sealed class Entry
    {
        public readonly Lock Gate = new();

        // Sayaç 0'dan başlar: yeni girdi ilk dokunuşta kesin sıra alır.
        public long LastUsed = -1;
        private volatile State _state = State.Empty;

        public State State
        {
            get => _state;
            set => _state = value;
        }

        // Gate altında okunur ve yazılır.
        public Task? Flight { get; set; }
    }
}

/// <summary>
/// Dış kimlik sağlayıcısı uyarılarının oran sınırı: (kapsam, neden) başına dakikada en çok bir kayıt (<see cref="TimeProvider"/>).
/// Tablo sınırlıdır; doluyken süresi geçen kayıtlar budanır.
/// </summary>
internal sealed class FailureLogThrottle(TimeProvider timeProvider)
{
    internal const int MaxKeys = 1_024;

    internal static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);

    private readonly Lock _lock = new();
    private readonly Dictionary<(string Scope, string Reason), DateTimeOffset> _lastLogged = [];

    /// <summary>Kayıt yazılacaksa true döner ve anı işaretler.</summary>
    public bool ShouldLog(string scope, string reason)
    {
        var now = timeProvider.GetUtcNow();
        lock (_lock)
        {
            if (_lastLogged.TryGetValue((scope, reason), out var last) && now - last < Interval)
            {
                return false;
            }

            if (_lastLogged.Count >= MaxKeys)
            {
                // Süresi geçen kayıt hiçbir şeyi bastırmaz; hepsi pencere içindeyse tablo boşalır (en kötü durumda
                // bir kayıt fazla yazılır, bellek sınırlı kalır).
                foreach (var (key, logged) in _lastLogged.ToArray())
                {
                    if (now - logged >= Interval)
                    {
                        _lastLogged.Remove(key);
                    }
                }

                if (_lastLogged.Count >= MaxKeys)
                {
                    _lastLogged.Clear();
                }
            }

            _lastLogged[(scope, reason)] = now;
            return true;
        }
    }
}
