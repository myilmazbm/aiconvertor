using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Net.Http.Headers;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AiConvertor.Core.Security;
using AiConvertor.Policies.Authentication;
using Microsoft.Extensions.Logging;

namespace AiConvertor.Policies.External;

/// <summary>
/// Introspection ucu (RFC 7662): URL, güven paketi ve hazır <c>Authorization: Basic</c> değeri. Politika örneği başına bir
/// kez kurulur. Metin gösterimi yalnız tür adıdır: <see cref="Authorization"/> istemci secret'ını taşır.
/// </summary>
internal sealed class IntrospectionEndpoint
{
    public IntrospectionEndpoint(Uri url, CertificateBundle? truststore, string clientId, string clientSecret)
    {
        ArgumentNullException.ThrowIfNull(url);
        Url = url;
        Truststore = truststore;

        // RFC 6749 §2.3.1: kimlik ve secret önce form kodlanır, sonra "id:secret" base64 yazılır.
        var parameter = Convert.ToBase64String(
            Encoding.UTF8.GetBytes(Uri.EscapeDataString(clientId) + ":" + Uri.EscapeDataString(clientSecret)));
        Authorization = new AuthenticationHeaderValue("Basic", parameter);

        // Farklı güven ya da secret ile kurulan uç, sonucu ve hata penceresini paylaşmaz (6bG-2).
        Key = url.AbsoluteUri + "\n" + clientId + "\n" + truststore?.Identity + "\n" + CredentialDigest(parameter);
    }

    public Uri Url { get; }

    public CertificateBundle? Truststore { get; }

    public AuthenticationHeaderValue Authorization { get; }

    /// <summary>
    /// (<c>introspection_url</c>, <c>client_id</c>, truststore kimliği, istemci kimlik bilgisinin SHA-256 özeti) dörtlüsünün
    /// anahtarı. Truststore yoksa kimlik boştur. Özet, <c>Authorization</c> parametresinin UTF-8 baytlarınındır; küçük harf
    /// hex'tir (64 karakter). Anahtar secret'ı ve parametreyi düz taşımaz; mutlak URI satır sonu içermez.
    /// </summary>
    public string Key { get; }

    /// <summary>İstek gövdesi: <c>token=&lt;URL kodlu&gt;&amp;token_type_hint=access_token</c>. Token sorgu dizesine yazılmaz.</summary>
    internal static byte[] Form(string token) =>
        Encoding.UTF8.GetBytes("token=" + Uri.EscapeDataString(token) + "&token_type_hint=access_token");

    private static string CredentialDigest(string parameter)
    {
        var bytes = Encoding.UTF8.GetBytes(parameter);
        try
        {
            return Convert.ToHexStringLower(SHA256.HashData(bytes));
        }
        finally
        {
            // Dizi kimlik bilgisini taşır.
            CryptographicOperations.ZeroMemory(bytes);
        }
    }
}

/// <summary>Çağıran politikanın süreleri: <c>cache_seconds</c>, <c>negative_cache_seconds</c> ve <c>timeout_seconds</c>.</summary>
internal readonly record struct IntrospectionTiming(TimeSpan Cache, TimeSpan Negative, TimeSpan Timeout);

/// <summary>
/// Introspection yanıtının kullanılan kısmı. Özne <c>sub</c>'dır, yoksa <c>client_id</c>'dir
/// (<paramref name="SubjectIsClientId"/>); ikisi de yoksa null. <paramref name="Issuer"/> yanıtın <c>iss</c>'idir (yoksa
/// null), <paramref name="Audiences"/> <c>aud</c>'udur (yoksa boş). Değerler yanıttaki gibidir: politikaya göre süzülmez,
/// çünkü sonuç farklı kitleli politikalar arasında paylaşılır.
/// </summary>
/// <remarks>Kayıt eşitliği <paramref name="Audiences"/>'ta başvuruya dayanır.</remarks>
internal sealed record IntrospectionResult(bool Active, string? Subject, bool SubjectIsClientId, DateTimeOffset? Expires,
    string? Issuer, IReadOnlyList<string> Audiences)
{
    internal static IntrospectionResult Inactive { get; } = new(false, null, false, null, null, []);

    // Yinelenen alan reddedilir: aynı yanıtta iki "active" hangisinin geçerli olduğunu belirsiz kılar.
    private static readonly JsonDocumentOptions Options = new() { AllowDuplicateProperties = false };

    /// <summary>
    /// Gövde JSON nesnesiyse ve <c>active</c> boolean ise sonucu verir. Etkin yanıtta tür kuralları şunlardır (aksi yanıt
    /// geçersizdir): <c>sub</c>, <c>client_id</c>, <c>iss</c>, <c>token_type</c> ve <c>token_use</c> varsa boş olmayan
    /// dize; <c>exp</c> varsa sayı; <c>aud</c> varsa boş olmayan dize ya da en çok
    /// <see cref="IntrospectionCache.MaxAudiences"/> öğeli, her öğesi boş olmayan dize olan dizi (boş dizi kitle yok
    /// demektir).
    /// </summary>
    /// <remarks>
    /// Tür denetimlerinden sonra token türü sınanır: <c>token_type</c> varsa ASCII büyük/küçük harf duyarsız
    /// <c>Bearer</c>, <c>token_use</c> varsa ordinal <c>access_token</c> ya da <c>access</c> olmalı ve <c>cnf</c> üyesi
    /// (değeri ne olursa olsun) bulunmamalıdır. Uymayan etkin yanıt <see cref="Inactive"/>'dir. Ürün yalnız Bearer
    /// kullanımını doğrular (RFC 6750); göndericiye bağlı token'ın kanıtı denetlenemez (RFC 8705 §3, RFC 9449 §6.2;
    /// K-031 (n)) ve IdP <c>token_type_hint</c>'i yok sayıp refresh token'ı etkin bulabilir (RFC 7662 §2.1).
    /// </remarks>
    internal static bool TryParse(ReadOnlyMemory<byte> body, [NotNullWhen(true)] out IntrospectionResult? result)
    {
        result = null;
        try
        {
            using var document = JsonDocument.Parse(body, Options);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("active", out var active)
                || active.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            {
                return false;
            }

            if (!active.GetBoolean())
            {
                result = Inactive;
                return true;
            }

            if (!TryReadString(root, "sub", out var subject) || !TryReadString(root, "client_id", out var clientId)
                || !TryReadExpiry(root, out var expires) || !TryReadString(root, "iss", out var issuer)
                || !TryReadAudiences(root, out var audiences) || !TryReadString(root, "token_type", out var tokenType)
                || !TryReadString(root, "token_use", out var tokenUse))
            {
                return false;
            }

            // cnf bağlama denetimi gelene kadar göndericiye bağlı token reddedilir; IdP token_type yazmasa da.
            if ((tokenType is not null && !Ascii.EqualsIgnoreCase(tokenType, "Bearer"))
                || tokenUse is not (null or "access_token" or "access")
                || root.TryGetProperty("cnf", out _))
            {
                result = Inactive;
                return true;
            }

            result = new IntrospectionResult(true, subject ?? clientId, subject is null && clientId is not null, expires,
                issuer, audiences);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    // Alan yoksa true ve null.
    private static bool TryReadString(JsonElement root, string name, out string? value)
    {
        value = null;
        if (!root.TryGetProperty(name, out var element))
        {
            return true;
        }

        value = element.ValueKind == JsonValueKind.String ? element.GetString() : null;
        return !string.IsNullOrEmpty(value);
    }

    // RFC 7519 §4.1.3: tek dize ya da dize dizisi. Alan yoksa ya da dizi boşsa true ve boş liste. Dizi tek geçişte okunur
    // (indeksleyici her erişimde baştan tarar) ve öğe tavanı girdinin belleğini sınırlar (6bM4-1, 6bG4-1).
    private static bool TryReadAudiences(JsonElement root, out IReadOnlyList<string> audiences)
    {
        audiences = [];
        if (!root.TryGetProperty("aud", out var element))
        {
            return true;
        }

        if (element.ValueKind == JsonValueKind.String)
        {
            var single = element.GetString();
            if (string.IsNullOrEmpty(single))
            {
                return false;
            }

            audiences = [single];
            return true;
        }

        if (element.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        var length = element.GetArrayLength();
        if (length == 0)
        {
            return true;
        }

        if (length > IntrospectionCache.MaxAudiences)
        {
            return false;
        }

        var items = new string[length];
        var index = 0;
        foreach (var item in element.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String || item.GetString() is not { Length: > 0 } value)
            {
                return false;
            }

            items[index++] = value;
        }

        audiences = items;
        return true;
    }

    // NumericDate (RFC 7519): kesirli değer aşağı yuvarlanır; DateTimeOffset aralığı dışı değer sınıra çekilir.
    private static bool TryReadExpiry(JsonElement root, out DateTimeOffset? expires)
    {
        expires = null;
        if (!root.TryGetProperty("exp", out var element))
        {
            return true;
        }

        if (element.ValueKind != JsonValueKind.Number || !element.TryGetDouble(out var seconds))
        {
            return false;
        }

        var min = DateTimeOffset.MinValue.ToUnixTimeSeconds();
        var max = DateTimeOffset.MaxValue.ToUnixTimeSeconds();
        expires = DateTimeOffset.FromUnixTimeSeconds(element.TryGetInt64(out var whole)
            ? Math.Clamp(whole, min, max)
            : (long)Math.Clamp(Math.Floor(seconds), min, max));
        return true;
    }
}

/// <summary>
/// Süreç geneli introspection önbelleği (MR-2; docs/politikalar.md "oauth2-introspection"). Revizyon takasını atlatır.
/// Sonuç anahtarı (uç anahtarı, SHA-256(token)) ikilisidir (<see cref="IntrospectionEndpoint.Key"/>); ham token saklanmaz.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>Olumlu sonuç <c>min(cache_seconds, exp − now)</c>, olumsuz sonuç <c>negative_cache_seconds</c> yaşar. Olumsuz
/// sonuç <c>active: false</c>, tür kuralına uymayan etkin yanıt (erişim token'ı olmayan <c>token_type</c> ya da
/// <c>token_use</c>, <c>cnf</c> üyesi; <see cref="IntrospectionResult.TryParse"/>) ya da geçmiş <c>exp</c>'tir. Girdiyi
/// paylaşan politikalar tazeliği kendi süreleriyle de sınar.</item>
/// <item>Uç başına son uç düzeyi hata anı tutulur; <c>negative_cache_seconds</c> içinde çağrı yapılmaz. Uç düzeyi hatalar
/// <c>blocked</c>, <c>connect</c> (beklenmeyen istisna dahil), <c>timeout</c> ve durum 401, 429 ya da 5xx'tir. Öteki
/// hatalar (öteki 200 dışı durumlar, <c>too_large</c>, <c>invalid</c>) istek düzeyidir: yalnız o çağrıyı bekleyenler null
/// alır, önbelleğe ve uç durumuna yazılmaz. Uçta en çok <see cref="MaxConcurrentCalls"/> çağrı uçuştadır; aşımda çağrı
/// yapılmaz.</item>
/// <item>Aynı anahtarın eşzamanlı istekleri tek çağrı yapar. Çağrı yalnız <c>timeout_seconds</c>'a bağlıdır; hiçbir isteğin
/// belirtecine bağlanmaz. Bekleyenler kendi belirteçlerini uygular; çağıranın iptali hata sayılmaz.</item>
/// <item>En çok <see cref="MaxEntries"/> sonuç tutulur; bunların en çok <see cref="MaxNegativeEntries"/>'i olumsuzdur.
/// Olumlu girdi olumsuz payı tüketmez: farklı token seli yalnız olumsuz payı doldurur ve meşru token'lar önbelleğe girmeye
/// devam eder (6bM3-2). Önbellek ya da yeni olumsuz sonuç için pay doluyken süresi geçenler en çok
/// <see cref="PruneInterval"/>'da bir budanır; budamadan sonra da yer yoksa sonuç önbelleğe alınmaz, karar yine
/// uygulanır. Yer yokken olumlu girdinin yerine gelen olumsuz sonuç eski girdiyi siler: bayat olumlu sonuç kalmaz.</item>
/// </list>
/// </remarks>
internal sealed partial class IntrospectionCache
{
    internal const int MaxEntries = 10_000;

    /// <summary>Olumsuz sonuçların payı: toplam kapasitenin dörtte biri.</summary>
    internal const int MaxNegativeEntries = MaxEntries / 4;

    internal const int MaxConcurrentCalls = 32;

    /// <summary>Yanıttaki <c>aud</c> dizisinin en çok öğe sayısı; aşan yanıt geçersizdir (istek düzeyi hata).</summary>
    internal const int MaxAudiences = 64;

    /// <summary>Yanıt gövdesinin sınırı (16 KiB).</summary>
    internal const int MaxResponseBytes = 16 * 1024;

    internal static readonly TimeSpan PruneInterval = TimeSpan.FromSeconds(1);

    /// <summary>
    /// Config'in en uzun <c>negative_cache_seconds</c>'ı: uç kaydı ancak hatası bundan eskiyse bırakılır. Sınırla aynı
    /// sabitten türer; sınır değişirse uç hata penceresi sessizce kısalmaz (6bM2-4).
    /// </summary>
    internal static readonly TimeSpan MaxErrorWindow =
        TimeSpan.FromSeconds(IntrospectionPolicyFactory.MaxNegativeCacheSeconds);

    private readonly Func<IntrospectionEndpoint, string, TimeSpan, CancellationToken, ValueTask<ExternalHttpResponse>> _call;
    private readonly ExternalCallMetrics _metrics;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger _logger;
    private readonly FailureLogThrottle _throttle;
    private readonly ConcurrentDictionary<ResultKey, Entry> _results = new();
    private readonly ConcurrentDictionary<string, EndpointState> _endpoints = new(StringComparer.Ordinal);
    private readonly Lock _lock = new();

    // _lock altında okunur ve yazılır. _negativeCount, _results'taki olumsuz girdilerin sayısıdır; girdi ekleme ve
    // çıkarma da _lock altındadır.
    private readonly Dictionary<ResultKey, Task<IntrospectionResult?>> _flights = [];
    private DateTimeOffset _lastPrune = DateTimeOffset.MinValue;
    private int _pruneCount;
    private int _negativeCount;

    internal IntrospectionCache(ExternalHttpClient client, ExternalCallMetrics metrics, TimeProvider timeProvider,
        ILogger logger)
        : this((endpoint, token, timeout, ct) => client.PostFormAsync(endpoint.Url, endpoint.Truststore,
            endpoint.Authorization, IntrospectionEndpoint.Form(token), MaxResponseBytes, timeout, ct),
            metrics, timeProvider, logger)
    {
    }

    /// <param name="call">Çağırıcı (uç, token, süre, belirteç); testler sahte çağırıcı verir.</param>
    internal IntrospectionCache(
        Func<IntrospectionEndpoint, string, TimeSpan, CancellationToken, ValueTask<ExternalHttpResponse>> call,
        ExternalCallMetrics metrics, TimeProvider timeProvider, ILogger logger)
    {
        ArgumentNullException.ThrowIfNull(call);
        ArgumentNullException.ThrowIfNull(metrics);
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentNullException.ThrowIfNull(logger);
        _call = call;
        _metrics = metrics;
        _timeProvider = timeProvider;
        _logger = logger;
        _throttle = new FailureLogThrottle(timeProvider);
    }

    internal int EntryCount => _results.Count;

    /// <summary>Önbellekteki olumsuz girdi sayısı (test gözlemi).</summary>
    internal int NegativeEntryCount
    {
        get
        {
            lock (_lock)
            {
                return _negativeCount;
            }
        }
    }

    /// <summary>Budama turu sayısı.</summary>
    internal int PruneCount => Volatile.Read(ref _pruneCount);

    /// <summary>Token'ın sonucu; null ise uç doğrulayamadı (401 ERR-407).</summary>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal async ValueTask<IntrospectionResult?> GetAsync(IntrospectionEndpoint endpoint, IntrospectionTiming timing,
        string scopeKey, string token, CancellationToken cancellationToken)
    {
        var key = ResultKey.Create(endpoint.Key, token);
        var now = _timeProvider.GetUtcNow();
        if (_results.TryGetValue(key, out var cached) && cached.IsUsable(now, timing))
        {
            return cached.Result;
        }

        // Kesintide farklı token seli kilide uğramadan döner.
        if (_endpoints.TryGetValue(endpoint.Key, out var known) && known.InErrorWindow(now, timing.Negative))
        {
            return null;
        }

        TaskCompletionSource<IntrospectionResult?>? started = null;
        Task<IntrospectionResult?>? flight = null;
        EndpointState? state = null;
        lock (_lock)
        {
            // Kilitsiz okumadan sonra bir çağrı bitmiş olabilir: karar kilit içinde yinelenir.
            now = _timeProvider.GetUtcNow();
            if (_results.TryGetValue(key, out cached) && cached.IsUsable(now, timing))
            {
                return cached.Result;
            }

            if (_flights.TryGetValue(key, out var running))
            {
                flight = running;
            }
            else
            {
                state = _endpoints.GetOrAdd(endpoint.Key, static _ => new EndpointState());
                if (state.InErrorWindow(now, timing.Negative))
                {
                    return null;
                }

                if (state.InFlight < MaxConcurrentCalls)
                {
                    state.InFlight++;
                    started = new TaskCompletionSource<IntrospectionResult?>(
                        TaskCreationOptions.RunContinuationsAsynchronously);
                    flight = _flights[key] = started.Task;
                }
            }
        }

        if (flight is null)
        {
            // Tavan aşımı uç hatası sayılmaz: önbelleğe yazılmaz.
            _metrics.CallRejected(ExternalCallMetrics.ConcurrencyReason);
            Log(scopeKey, ExternalCallMetrics.ConcurrencyReason);
            return null;
        }

        if (started is not null)
        {
            // Çağrı isteğin yürütme bağlamını (HttpContext, log kapsamı) taşımaz: paylaşılır ve istekten uzun yaşayabilir.
            using (ExecutionContext.SuppressFlow())
            {
                _ = Task.Run(() => CallAsync(endpoint, state!, key, token, timing, scopeKey, started), CancellationToken.None);
            }
        }

        return await flight.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    // Yanıtın sonuç olarak kabulü; değilse log nedeni ve hatanın uç düzeyi olup olmadığı. Uç düzeyi hata token'dan
    // bağımsızdır. Öteki hatalar token'ın içeriğine bağlı olabilir (WAF reddi, blok sayfası, gövde sınırı); uyumlu IdP
    // geçersiz token'a 200 ve active: false döner (RFC 7662 §2.2).
    private static (string? Reason, bool EndpointLevel) Evaluate(ExternalHttpResponse response,
        out IntrospectionResult? result)
    {
        result = null;
        return response.Failure switch
        {
            ExternalHttpFailure.Blocked => ("blocked", true),
            ExternalHttpFailure.Connect => ("connect", true),
            ExternalHttpFailure.Timeout => ("timeout", true),
            ExternalHttpFailure.TooLarge => ("too_large", false),
            _ when response.Status != 200 => ("status", IsEndpointLevelStatus(response.Status)),
            _ => IntrospectionResult.TryParse(response.Body, out result) ? (null, false) : ("invalid", false),
        };
    }

    // 401 istemci kimliğinin reddi, 429 bu istemcinin sınırlanması, 5xx IdP'nin kesintisidir.
    private static bool IsEndpointLevelStatus(int status) => status is 401 or 429 or (>= 500 and <= 599);

    private async Task CallAsync(IntrospectionEndpoint endpoint, EndpointState state, ResultKey key, string token,
        IntrospectionTiming timing, string scopeKey, TaskCompletionSource<IntrospectionResult?> done)
    {
        IntrospectionResult? result = null;
        string? reason;
        bool endpointLevel;
        try
        {
            (reason, endpointLevel) = Evaluate(
                await _call(endpoint, token, timing.Timeout, CancellationToken.None).ConfigureAwait(false), out result);
        }
        catch (Exception)
        {
            // Beklenmeyen hata (ör. kapanışta dispose edilmiş istemci) de fail-closed bir uç hatasıdır.
            (reason, endpointLevel) = ("connect", true);
        }

        try
        {
            Complete(endpoint.Key, state, key, result, endpointLevel, timing);

            // Log bekleyenler bırakılmadan yazılır: bekleyen istek döndüğünde kayıt görünürdür.
            if (reason is not null)
            {
                Log(scopeKey, reason);
            }
        }
        finally
        {
            done.TrySetResult(result);
        }
    }

    // İstek düzeyi hata hiçbir yere yazılmaz: aynı token sonraki istekte yeniden çağrı yaptırır.
    private void Complete(string endpointKey, EndpointState state, ResultKey key, IntrospectionResult? result,
        bool endpointLevel, IntrospectionTiming timing)
    {
        var now = _timeProvider.GetUtcNow();
        lock (_lock)
        {
            _flights.Remove(key);
            state.InFlight--;
            if (result is not null)
            {
                Store(key, result, now, timing);
            }
            else if (endpointLevel)
            {
                state.SetError(now);
            }

            if (state.InFlight == 0 && !state.InErrorWindow(now, MaxErrorWindow))
            {
                _endpoints.TryRemove(KeyValuePair.Create(endpointKey, state));
            }
        }
    }

    // _lock altında çağrılır.
    private void Store(ResultKey key, IntrospectionResult result, DateTimeOffset now, IntrospectionTiming timing)
    {
        // Süresi geçmiş etkin token olumsuz sonuçtur.
        var stored = result.Active && result.Expires <= now ? IntrospectionResult.Inactive : result;
        var lifetime = !stored.Active ? timing.Negative
            : stored.Expires is { } expires && expires - now < timing.Cache ? expires - now
            : timing.Cache;
        if (lifetime <= TimeSpan.Zero)
        {
            return;
        }

        var negative = !stored.Active;
        if (!Fits(key, negative, out var previous))
        {
            PruneIfDue(now);
            if (!Fits(key, negative, out previous))
            {
                // Yalnız olumlu girdinin yerine olumsuz sonuç geldiğinde eski girdi vardır: o silinir, bayat kalmaz.
                if (previous is not null)
                {
                    Remove(KeyValuePair.Create(key, previous));
                }

                return;
            }
        }

        _results[key] = new Entry(stored, now, now + lifetime);
        _negativeCount += (negative ? 1 : 0) - (previous is { Result.Active: false } ? 1 : 0);
    }

    // _lock altında çağrılır. Yeni anahtar toplam kapasiteye, olumsuz sonuç olumsuz paya sığmalıdır; olumsuz girdinin yerine
    // gelen olumsuz sonuç payı değiştirmez. previous anahtarın şimdiki girdisidir.
    private bool Fits(ResultKey key, bool negative, out Entry? previous)
    {
        _results.TryGetValue(key, out previous);
        return (previous is not null || _results.Count < MaxEntries)
            && (!negative || previous is { Result.Active: false } || _negativeCount < MaxNegativeEntries);
    }

    // _lock altında çağrılır; girdi hâlâ aynıysa çıkarır ve olumsuz sayacı günceller.
    private void Remove(KeyValuePair<ResultKey, Entry> pair)
    {
        if (_results.TryRemove(pair) && !pair.Value.Result.Active)
        {
            _negativeCount--;
        }
    }

    // _lock altında çağrılır. Tarama en çok PruneInterval'da birdir: dolu önbelleğe her eklemede yapılmaz.
    private void PruneIfDue(DateTimeOffset now)
    {
        if (now - _lastPrune < PruneInterval)
        {
            return;
        }

        _lastPrune = now;
        Volatile.Write(ref _pruneCount, _pruneCount + 1);
        foreach (var pair in _results)
        {
            if (now >= pair.Value.ExpiresAt)
            {
                Remove(pair);
            }
        }

        foreach (var pair in _endpoints)
        {
            if (pair.Value.InFlight == 0 && !pair.Value.InErrorWindow(now, MaxErrorWindow))
            {
                _endpoints.TryRemove(pair);
            }
        }
    }

    private void Log(string scopeKey, string reason)
    {
        if (_throttle.ShouldLog(scopeKey, reason))
        {
            LogIntrospectionFailed(_logger, scopeKey, reason);
        }
    }

    // URL, token, gövde ve client_secret yazılmaz.
    [LoggerMessage(EventId = 2, EventName = "IntrospectionFailed", Level = LogLevel.Warning,
        Message = "Token introspection failed for policy scope {ScopeKey}; reason: {Reason}.")]
    private static partial void LogIntrospectionFailed(ILogger logger, string scopeKey, string reason);

    /// <summary>Sonuç anahtarı: uç anahtarı ve token'ın SHA-256 özeti.</summary>
    private readonly record struct ResultKey(string Endpoint, ulong H0, ulong H1, ulong H2, ulong H3)
    {
        public static ResultKey Create(string endpoint, string token)
        {
            var max = Encoding.UTF8.GetMaxByteCount(token.Length);
            byte[]? rented = null;
            Span<byte> buffer = max <= 512 ? stackalloc byte[512] : (rented = ArrayPool<byte>.Shared.Rent(max));
            var length = 0;
            try
            {
                length = Encoding.UTF8.GetBytes(token, buffer);
                Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
                SHA256.HashData(buffer[..length], hash);
                var words = MemoryMarshal.Cast<byte, ulong>(hash);
                return new ResultKey(endpoint, words[0], words[1], words[2], words[3]);
            }
            finally
            {
                // Tampon kimlik bilgisini taşır.
                CryptographicOperations.ZeroMemory(buffer[..length]);
                if (rented is not null)
                {
                    ArrayPool<byte>.Shared.Return(rented);
                }
            }
        }
    }

    private sealed record Entry(IntrospectionResult Result, DateTimeOffset StoredAt, DateTimeOffset ExpiresAt)
    {
        // Aralıklar yarı açıktır: süre dolduğu anda geçmiştir.
        public bool IsUsable(DateTimeOffset now, IntrospectionTiming timing) =>
            now < ExpiresAt && now - StoredAt < (Result.Active ? timing.Cache : timing.Negative);
    }

    private sealed class EndpointState
    {
        // Hata yoksa long.MinValue.
        private long _errorAtTicks = long.MinValue;

        // _lock altında okunur ve yazılır.
        public int InFlight { get; set; }

        public void SetError(DateTimeOffset now) => Volatile.Write(ref _errorAtTicks, now.UtcTicks);

        public bool InErrorWindow(DateTimeOffset now, TimeSpan window)
        {
            var errorAt = Volatile.Read(ref _errorAtTicks);
            return errorAt != long.MinValue && now.UtcTicks - errorAt < window.Ticks;
        }
    }
}
