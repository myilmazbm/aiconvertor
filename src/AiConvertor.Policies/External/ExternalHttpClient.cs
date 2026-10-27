using System.Net;
using System.Net.Http.Headers;
using AiConvertor.Core.Outbound;
using AiConvertor.Core.Security;

namespace AiConvertor.Policies.External;

/// <summary>
/// Dış kimlik sağlayıcısı istemcisi (K-031 (i); docs/politikalar.md "jwt", "oauth2-introspection"): uzak JWKS (GET) ve
/// introspection (POST) çağrıları ortamın giden kurallarıyla (<see cref="IActiveOutboundRules"/>) Outbound Guard'dan
/// geçer. DI tekilidir; çağrılar önbelleklerin tek uçuşlu, paylaşılan çağrılarından yapılır.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>Güven profili başına bir invoker kurulur; anahtar truststore kimliğidir (yoksa boş dize). Handler yönlendirme
/// izlemez; 3xx olduğu gibi döner.</item>
/// <item>En çok <see cref="MaxProfiles"/> profil tutulur. Yeni profil gerektiğinde en uzun süredir kullanılmayan profil
/// sözlükten çıkar ve <see cref="RetireDelay"/> sonra dispose edilir. Ret yolu yoktur: truststore rotasyonu her seferinde
/// yeni profil üretir; uzun ömürlü Worker'da profiller birikmemeli ve çekimler kalıcı olarak düşmemelidir.</item>
/// </list>
/// </remarks>
internal sealed class ExternalHttpClient : IDisposable
{
    internal const int MaxProfiles = 64;

    /// <summary>Çıkarılan profilin dispose gecikmesi; en uzun çağrı süresinden (30 sn) uzundur.</summary>
    internal static readonly TimeSpan RetireDelay = TimeSpan.FromSeconds(60);

    private const int InitialBufferBytes = 4_096;
    private const string FormMediaType = "application/x-www-form-urlencoded";
    private const string JsonMediaType = "application/json";

    private readonly OutboundGuard _guard;
    private readonly TimeSpan _connectTimeout;
    private readonly TimeProvider _timeProvider;
    private readonly Lock _lock = new();
    private readonly Dictionary<string, Profile> _profiles = new(StringComparer.Ordinal);
    private readonly HashSet<Profile> _retired = [];
    private long _useClock;
    private bool _disposed;

    /// <exception cref="ArgumentOutOfRangeException"><see cref="ExternalHttpOptions.ConnectTimeout"/> 1–60 sn dışında.</exception>
    internal ExternalHttpClient(IActiveOutboundRules rules, IDnsResolver dnsResolver,
        LoopbackOutboundExemption? loopbackExemption, ExternalHttpOptions options, TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(dnsResolver);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(timeProvider);
        if (options.ConnectTimeout < ExternalHttpOptions.MinConnectTimeout
            || options.ConnectTimeout > ExternalHttpOptions.MaxConnectTimeout)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "ConnectTimeout must be 1-60 seconds.");
        }

        _guard = new OutboundGuard(() => rules.Current, dnsResolver, loopbackExemption);
        _connectTimeout = options.ConnectTimeout;
        _timeProvider = timeProvider;
    }

    /// <summary>Sözlükteki profil sayısı.</summary>
    internal int ProfileCount
    {
        get
        {
            lock (_lock)
            {
                return _profiles.Count;
            }
        }
    }

    /// <summary>Sözlükten çıkarılmış, dispose'u bekleyen profil sayısı.</summary>
    internal int RetiredCount
    {
        get
        {
            lock (_lock)
            {
                return _retired.Count;
            }
        }
    }

    /// <summary>
    /// GET çağrısı (HTTP/2, daha düşük sürüme izinli). Toplam süre <paramref name="timeout"/>'tur ve
    /// <see cref="TimeProvider"/> ile ölçülür; dolarsa sonuç <see cref="ExternalHttpFailure.Timeout"/>'tur. Gövde
    /// <paramref name="maxBytes"/> + 1 bayta dek okunur; aşarsa <see cref="ExternalHttpFailure.TooLarge"/>.
    /// </summary>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal ValueTask<ExternalHttpResponse> GetAsync(Uri url, CertificateBundle? truststore, int maxBytes,
        TimeSpan timeout, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(url);
        return SendAsync(new HttpRequestMessage(HttpMethod.Get, url), truststore, maxBytes, timeout, cancellationToken);
    }

    /// <summary>
    /// Form gövdeli POST çağrısı (RFC 7662 introspection): <c>Content-Type: application/x-www-form-urlencoded</c>,
    /// <c>Accept: application/json</c> ve verilen <c>Authorization</c>. Sürüm, süre, gövde sınırı ve iptal kuralları
    /// <see cref="GetAsync"/>'inkiyle aynıdır.
    /// </summary>
    /// <param name="form">URL kodlanmış form gövdesi; çağrı sürerken değişmemelidir.</param>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal ValueTask<ExternalHttpResponse> PostFormAsync(Uri url, CertificateBundle? truststore,
        AuthenticationHeaderValue authorization, ReadOnlyMemory<byte> form, int maxBytes, TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(url);
        ArgumentNullException.ThrowIfNull(authorization);
        var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = new ReadOnlyMemoryContent(form) };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue(FormMediaType);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(JsonMediaType));
        request.Headers.Authorization = authorization;
        return SendAsync(request, truststore, maxBytes, timeout, cancellationToken);
    }

    public void Dispose()
    {
        List<Profile> owned;
        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            owned = [.. _profiles.Values, .. _retired];
            _profiles.Clear();
            _retired.Clear();
        }

        foreach (var profile in owned)
        {
            profile.Dispose();
        }
    }

    // İsteğin sahibi bu metottur ve onu bırakır.
    private async ValueTask<ExternalHttpResponse> SendAsync(HttpRequestMessage request, CertificateBundle? truststore,
        int maxBytes, TimeSpan timeout, CancellationToken cancellationToken)
    {
        using (request)
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBytes);
            ArgumentOutOfRangeException.ThrowIfGreaterThan(maxBytes, Array.MaxLength - 1);
            ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(timeout, TimeSpan.Zero);
            cancellationToken.ThrowIfCancellationRequested();

            var invoker = Acquire(truststore);
            request.Version = HttpVersion.Version20;
            request.VersionPolicy = HttpVersionPolicy.RequestVersionOrLower;
            using var deadline = new CancellationTokenSource(timeout, _timeProvider);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token);
            try
            {
                using var response = await invoker.SendAsync(request, linked.Token).ConfigureAwait(false);
                var status = (int)response.StatusCode;
                var mediaType = response.Content.Headers.ContentType?.MediaType;
                if (status is < 200 or > 299)
                {
                    return new ExternalHttpResponse(ExternalHttpFailure.None, status, mediaType, ReadOnlyMemory<byte>.Empty);
                }

                var body = await ReadBodyAsync(response.Content, maxBytes, linked.Token).ConfigureAwait(false);
                return body is { } read
                    ? new ExternalHttpResponse(ExternalHttpFailure.None, status, mediaType, read)
                    : new ExternalHttpResponse(ExternalHttpFailure.TooLarge, status, mediaType, ReadOnlyMemory<byte>.Empty);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (deadline.IsCancellationRequested && IsTransport(ex))
            {
                return ExternalHttpResponse.Failed(ExternalHttpFailure.Timeout);
            }
            catch (HttpRequestException ex) when (IsBlocked(ex))
            {
                return ExternalHttpResponse.Failed(ExternalHttpFailure.Blocked);
            }
            catch (Exception ex) when (IsTransport(ex))
            {
                // Handler'ın kendi bağlantı süresi de (TaskCanceledException) bağlantı hatasıdır.
                return ExternalHttpResponse.Failed(ExternalHttpFailure.Connect);
            }
        }
    }

    private static bool IsTransport(Exception ex) => ex is HttpRequestException or IOException or OperationCanceledException;

    private static bool IsBlocked(Exception ex)
    {
        for (var current = ex.InnerException; current is not null; current = current.InnerException)
        {
            if (current is OutboundBlockedException)
            {
                return true;
            }
        }

        return false;
    }

    // Bildirilen uzunluk sınırı aşıyorsa gövde okunmaz; bildirilmemiş ya da yanlış bildirilmiş uzunlukta okuma
    // maxBytes + 1'de durur. Sınır aşılırsa null.
    private static async ValueTask<ReadOnlyMemory<byte>?> ReadBodyAsync(HttpContent content, int maxBytes,
        CancellationToken cancellationToken)
    {
        var declared = content.Headers.ContentLength;
        if (declared > maxBytes)
        {
            return null;
        }

        var limit = maxBytes + 1;
        var buffer = new byte[(int)Math.Min(limit, declared is { } length ? length + 1 : InitialBufferBytes)];
        var count = 0;
        var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        await using (stream.ConfigureAwait(false))
        {
            while (true)
            {
                if (count == buffer.Length)
                {
                    if (count == limit)
                    {
                        break;
                    }

                    Array.Resize(ref buffer, (int)Math.Min(limit, (long)buffer.Length * 2));
                }

                var read = await stream.ReadAsync(buffer.AsMemory(count), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                count += read;
            }
        }

        // Koşullu ifade (c ? null : memory) kullanılmaz: oradaki null, dizi dönüşümüyle boş bir Memory'ye çevrilir;
        // sonuç null olmaz ve aşırı gövde boş gövde gibi döner.
        if (count > maxBytes)
        {
            return null;
        }

        return buffer.AsMemory(0, count);
    }

    private HttpMessageInvoker Acquire(CertificateBundle? truststore)
    {
        var key = truststore?.Identity ?? "";
        lock (_lock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_profiles.TryGetValue(key, out var profile))
            {
                if (_profiles.Count >= MaxProfiles)
                {
                    RetireLeastRecentlyUsed();
                }

                var handler = _guard.CreateHandler(new OutboundHandlerOptions
                {
                    ConnectTimeout = _connectTimeout,
                    MaxAutomaticRedirections = 0,
                    Truststore = truststore,
                });
                profile = new Profile(new HttpMessageInvoker(handler, disposeHandler: true));
                _profiles.Add(key, profile);
            }

            profile.LastUsed = ++_useClock;
            return profile.Invoker;
        }
    }

    // Kilit içinde çağrılır. Uçuştaki çağrılar eski invoker'la sürer; dispose en uzun çağrıdan sonradır.
    private void RetireLeastRecentlyUsed()
    {
        var oldest = _profiles.MinBy(pair => pair.Value.LastUsed);
        _profiles.Remove(oldest.Key);
        var profile = oldest.Value;
        _retired.Add(profile);
        profile.Timer = _timeProvider.CreateTimer(static state =>
        {
            var (owner, retired) = ((ExternalHttpClient, Profile))state!;
            owner.Release(retired);
        }, (this, profile), RetireDelay, Timeout.InfiniteTimeSpan);
    }

    private void Release(Profile profile)
    {
        lock (_lock)
        {
            // İstemci önce dispose edildiyse profil onunla bırakıldı.
            if (!_retired.Remove(profile))
            {
                return;
            }
        }

        profile.Dispose();
    }

    private sealed class Profile(HttpMessageInvoker invoker) : IDisposable
    {
        public HttpMessageInvoker Invoker { get; } = invoker;

        public long LastUsed { get; set; }

        public ITimer? Timer { get; set; }

        public void Dispose()
        {
            Timer?.Dispose();
            Invoker.Dispose();
        }
    }
}
