using System.Collections.ObjectModel;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Outbound;
using AiConvertor.Core.Security;
using AiConvertor.Gateway.Forwarding;

namespace AiConvertor.Gateway.Upstreams;

/// <summary>
/// Snapshot'taki bir upstream'in çalışma nesnesi: primary ve failover hedefleri, hedef durumları, çözülmüş ayarlar
/// (hedef durumu ve aktif health check), trafik sinyali tavanı, dengeleyici ve bağlantı profili. Değişmezdir ve eşzamanlı
/// kullanıma açıktır. Her snapshot derlemesi yeni bir örnek kurar; dengeleyici durumu (sayaç, ofset) böylece her takasta
/// sıfırlanır. Hedef durumları ve proxy düzeyi durum (bulkhead, retry bütçesi) ise <see cref="UpstreamStateRegistry"/>'den
/// gelir ve takası atlatır.
/// </summary>
internal sealed class UpstreamRuntime
{
    private static readonly IReadOnlyDictionary<string, CertificateBundle> NoTruststores =
        ReadOnlyDictionary<string, CertificateBundle>.Empty;

    private readonly string[] _destinations;
    private readonly TargetState[] _primaries;
    private readonly (string Url, TargetState State)[] _failovers;
    private readonly ILoadBalancer _balancer;

    private UpstreamRuntime(
        string proxyId,
        string[] destinations,
        TargetState[] primaries,
        (string Url, TargetState State)[] failovers,
        TargetPolicy policy,
        ResolvedActiveHealthCheck? activeHealth,
        ILoadBalancer balancer,
        HttpClientKey clientKey,
        BackendHttpVersion httpVersion,
        RetryPolicy retryPolicy,
        StatusCodeSet circuitFailureStatuses,
        ProxyUpstreamState proxyState,
        int maxConcurrentRequests)
    {
        ProxyId = proxyId;
        CircuitFailureStatuses = circuitFailureStatuses;
        ProxyState = proxyState;
        MaxConcurrentRequests = maxConcurrentRequests;
        _destinations = destinations;
        _primaries = primaries;
        _failovers = failovers;
        _balancer = balancer;
        Destinations = Array.AsReadOnly(destinations);
        Primaries = Array.AsReadOnly(primaries);
        Failovers = Array.AsReadOnly(failovers);
        Policy = policy;
        ActiveHealth = activeHealth;
        Gate = new TrafficSignalGate(primaries);
        ClientKey = clientKey;
        HttpVersion = httpVersion;
        RetryPolicy = retryPolicy;
        CanReattempt = retryPolicy.Count > 0 || failovers.Length > 0;

        // Sağlık yoklamaları yönlendirme izlemez (T-M3-07). Yönlendirmesiz profilde yoklama aynı istemciyi kullanır.
        ProbeClientKey = clientKey.Options.MaxAutomaticRedirections == 0
            ? clientKey
            : clientKey with { Options = clientKey.Options with { MaxAutomaticRedirections = 0 } };
    }

    /// <summary>Hedef durumlarının anahtarındaki proxy kimliği.</summary>
    public string ProxyId { get; }

    /// <summary>
    /// Proxy'nin bulkhead sayacı ve retry bütçesi; <see cref="UpstreamStateRegistry"/>'den gelir ve takası atlatır.
    /// </summary>
    public ProxyUpstreamState ProxyState { get; }

    /// <summary>
    /// Worker başına eşzamanlı istek sınırı (bulkhead, FR-2.7): <c>max_concurrent_requests</c>, yoksa
    /// <see cref="UpstreamDefaults.MaxConcurrentRequests"/>.
    /// </summary>
    public int MaxConcurrentRequests { get; }

    /// <summary>
    /// Trafik isteklerinin bağlantı profili (<c>upstream.connection</c>); <c>connection</c> yoksa
    /// <see cref="HttpClientKey.Default"/>. <c>connection.truststore</c>'un paketi
    /// <see cref="OutboundHandlerOptions.Truststore"/>'dadır; paket değer eşitlikli olduğu için aynı truststore'a ve
    /// ayarlara başvuran upstream'ler tek istemciyi paylaşır (K-018).
    /// </summary>
    public HttpClientKey ClientKey { get; }

    /// <summary>
    /// Sağlık yoklamalarının bağlantı profili: <see cref="ClientKey"/>'in yönlendirme izlemeyen biçimi. Yönlendirmesiz
    /// profilde <see cref="ClientKey"/>'e eşittir.
    /// </summary>
    public HttpClientKey ProbeClientKey { get; }

    /// <summary>Backend'e konuşulan HTTP sürümü (<c>connection.http_version</c>); <c>connection</c> yoksa auto.</summary>
    public BackendHttpVersion HttpVersion { get; }

    /// <summary>Primary hedeflerin adresleri, snapshot sırasıyla; sondaki '/' karakterleri kırpılmıştır.</summary>
    public IReadOnlyList<string> Destinations { get; }

    /// <summary>Primary hedeflerin durumları; <see cref="Destinations"/> ve dengeleyici indeksleriyle hizalıdır.</summary>
    public IReadOnlyList<TargetState> Primaries { get; }

    /// <summary>failover_only hedeflerin adresleri (kırpılmış) ve durumları, snapshot sırasıyla.</summary>
    public IReadOnlyList<(string Url, TargetState State)> Failovers { get; }

    /// <summary>Hedef durumlarına verilen, varsayılanları çözülmüş ayarlar.</summary>
    public TargetPolicy Policy { get; }

    /// <summary>
    /// Aktif health check'in varsayılanları çözülmüş ayarları; <c>health_check.active</c> yoksa null ve aktif sağlık
    /// kapalıdır. Yoklamaları <see cref="ActiveHealthMonitor"/> yapar.
    /// </summary>
    public ResolvedActiveHealthCheck? ActiveHealth { get; }

    /// <summary>
    /// Primary hedeflerin pasif dışlama ve devre açma için ortak tavanı (3G-5); failover hedefleri tavansızdır.
    /// </summary>
    public TrafficSignalGate Gate { get; }

    /// <summary>
    /// Devre penceresinde hata sayılan 5xx kodları (<c>circuit_breaker.failure_statuses</c>, 3G-5); alan yoksa boştur ve
    /// bütün 5xx devre için hatadır. Sonuç sınıflandırması <see cref="UpstreamAttempt.ToOutcome(UpstreamAttemptKind, int,
    /// StatusCodeSet)"/>'tadır.
    /// </summary>
    public StatusCodeSet CircuitFailureStatuses { get; }

    /// <summary>Varsayılanları çözülmüş retry ayarları; <c>retry</c> yoksa <see cref="Upstreams.RetryPolicy.None"/>.</summary>
    public RetryPolicy RetryPolicy { get; }

    /// <summary>
    /// İstek birden çok deneme alabilir mi: <c>count</c> sıfırdan büyük ya da failover hedefi var. false ise istek tek
    /// denemedir; akışlı gövde sarmalayıcısı yalnız deadline zamanlayıcısı kurulan rotada ya da yanıt ön okuması açıkken
    /// kurulur.
    /// </summary>
    public bool CanReattempt { get; }

    /// <summary>
    /// Dengeleyicinin seçtiği primary hedefin adresi. Yalnız testler; sağlık ve devre durumunu dikkate almaz. İstek yolu
    /// <see cref="TryAcquirePrimary"/> ve <see cref="TryAcquireFailover"/> kullanır.
    /// </summary>
    public string NextDestination() => _destinations[_balancer.Next()];

    /// <summary>
    /// İzin veren bir primary hedef seçer (FR-2.2, FR-2.5). İstek yolundadır; kilitsiz ve ayırmasızdır. Sırayla:
    /// <list type="number">
    /// <item>Dengeleyiciden en çok primary sayısı kadar çekiliş yapılır; <paramref name="avoidIndex"/> ya da izin vermeyen
    /// hedef atlanır ve izin veren ilk hedef seçilir.</item>
    /// <item>Bulunamazsa son çekilen indeksten sonra gelen primary'ler sırayla taranır (<paramref name="avoidIndex"/>
    /// hariç).</item>
    /// <item>O da yoksa ve <paramref name="avoidIndex"/> verilmişse kaçınılan hedef denenir.</item>
    /// </list>
    /// </summary>
    /// <param name="now">İzin anı.</param>
    /// <param name="avoidIndex">Kaçınılacak primary indeksi (önceki deneme); -1 ise yoktur.</param>
    /// <param name="lease">Seçilen hedefin izni; false dönüşte boştur.</param>
    public bool TryAcquirePrimary(DateTimeOffset now, int avoidIndex, out TargetLease lease)
    {
        var count = _primaries.Length;
        ArgumentOutOfRangeException.ThrowIfLessThan(avoidIndex, -1);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(avoidIndex, count);

        var policy = Policy;

        // Yeniden çekiliş, kullanılamayan hedefin payını kalan hedeflere kendi dengeleme oranlarıyla dağıtır; yük
        // listede ardından gelen tek komşuya yığılmaz.
        var index = 0;
        for (var draw = 0; draw < count; draw++)
        {
            index = _balancer.Next();
            if (index != avoidIndex && TryLeasePrimary(index, policy, now, out lease))
            {
                return true;
            }
        }

        // Çekilişler hep kullanılamayan hedefe düşebilir (random, baskın ağırlık); tarama izin veren hedefi kaçırmaz.
        // Son çekilen indeks çekilişte denendi.
        for (var k = 1; k < count; k++)
        {
            var candidate = (index + k) % count;
            if (candidate != avoidIndex && TryLeasePrimary(candidate, policy, now, out lease))
            {
                return true;
            }
        }

        if (avoidIndex >= 0 && TryLeasePrimary(avoidIndex, policy, now, out lease))
        {
            return true;
        }

        lease = default;
        return false;
    }

    /// <summary>
    /// failover_only hedefleri snapshot sırasıyla, <paramref name="cursor"/> konumundan başlayarak dener (FR-2.6 failover
    /// sırası). İzin veren ilk hedefte <paramref name="cursor"/> onun bir sonrasına ilerler; böylece her failover hedefi
    /// istek başına en çok bir kez denenir. Hedef bulunamazsa false döner ve <paramref name="cursor"/> değişmez. Failover
    /// hedefleri ortak tavana (<see cref="Gate"/>) tabi değildir.
    /// </summary>
    /// <param name="cursor">İstek başına 0'dan başlayan konum; negatif olamaz.</param>
    /// <param name="now">İzin anı.</param>
    /// <param name="lease">Seçilen hedefin izni; false dönüşte boştur.</param>
    public bool TryAcquireFailover(ref int cursor, DateTimeOffset now, out TargetLease lease)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(cursor);

        var policy = Policy;
        for (var i = cursor; i < _failovers.Length; i++)
        {
            var (url, state) = _failovers[i];
            var permit = state.TryAcquire(policy, now);
            if (permit != TargetPermit.Denied)
            {
                cursor = i + 1;
                lease = new TargetLease(this, state, url, -1, permit);
                return true;
            }
        }

        lease = default;
        return false;
    }

    /// <summary>
    /// Yeniden deneme için izin verecek bir hedef var mı; izin almadan ve durumu değiştirmeden okur (T-M3-08).
    /// <paramref name="remainingPrimaryAttempts"/> sıfırdan büyükse primary'ler <see cref="TryAcquirePrimary"/>'deki
    /// sırayla (kaçınılan hedef en sonda), ardından <paramref name="failoverCursor"/>'dan başlayan failover hedefleri
    /// bakılır.
    /// </summary>
    public bool HasAvailableCandidate(DateTimeOffset now, int remainingPrimaryAttempts, int failoverCursor,
        int avoidIndex)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(avoidIndex, -1);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(avoidIndex, _primaries.Length);
        ArgumentOutOfRangeException.ThrowIfNegative(failoverCursor);

        var policy = Policy;
        if (remainingPrimaryAttempts > 0)
        {
            for (var i = 0; i < _primaries.Length; i++)
            {
                if (i != avoidIndex && _primaries[i].IsSelectable(policy, now))
                {
                    return true;
                }
            }

            if (avoidIndex >= 0 && _primaries[avoidIndex].IsSelectable(policy, now))
            {
                return true;
            }
        }

        for (var i = failoverCursor; i < _failovers.Length; i++)
        {
            if (_failovers[i].State.IsSelectable(policy, now))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Yalnız testler; sağlık ve devre durumunu dikkate almaz. Hedef durumları paylaşılmayan, yalıtılmış yeni bir kayıttan
    /// alınır. Verilen <paramref name="random"/> thread-safe değildir; üretim <see cref="Random.Shared"/> kullanır.
    /// </summary>
    public static UpstreamRuntime Create(Upstream upstream, Random? random = null) =>
        Create(string.Empty, upstream, new UpstreamStateRegistry(), NoTruststores, random);

    /// <summary>Ortamın truststore'ları olmadan kurar; <c>connection.truststore</c>'lu upstream'de istisna fırlatır.</summary>
    public static UpstreamRuntime Create(string proxyId, Upstream upstream, UpstreamStateRegistry states,
        Random? random = null) =>
        Create(proxyId, upstream, states, NoTruststores, random);

    /// <summary>
    /// Upstream'den çalışma nesnesini kurar; hedef durumlarını <paramref name="states"/>'ten
    /// <c>(<paramref name="proxyId"/>, kırpılmış URL)</c> anahtarıyla, proxy düzeyi durumu <paramref name="proxyId"/>
    /// anahtarıyla alır. Yalnız primary hedefler dengeleyiciye girer;
    /// failover_only hedefler failover zincirindedir. Primary hedef yoksa <see cref="ArgumentException"/> fırlatılır
    /// (doğrulayıcı bunu önler). <c>connection.truststore</c> <paramref name="truststores"/>'ta (ortamın derlenmiş
    /// truststore'ları) bulunmazsa <see cref="InvalidOperationException"/> fırlatılır; Core doğrulaması adı denetlediği
    /// için bu bir programlama hatasıdır ve derleme <c>snapshot_compile_failed</c> ile durur. <paramref name="random"/>
    /// null ise <see cref="Random.Shared"/> kullanılır; verilen örnek thread-safe değildir ve yalnız deterministik
    /// testler içindir.
    /// </summary>
    public static UpstreamRuntime Create(string proxyId, Upstream upstream, UpstreamStateRegistry states,
        IReadOnlyDictionary<string, CertificateBundle> truststores, Random? random = null)
    {
        ArgumentNullException.ThrowIfNull(proxyId);
        ArgumentNullException.ThrowIfNull(upstream);
        ArgumentNullException.ThrowIfNull(states);
        ArgumentNullException.ThrowIfNull(truststores);

        var targets = upstream.Targets;
        var destinations = new List<string>(targets.Count);
        var weights = new List<int>(targets.Count);
        var failoverUrls = new List<string>();
        for (var i = 0; i < targets.Count; i++)
        {
            var target = targets[i];

            // Sondaki '/' kırpılır; iletimde istek yolu adrese eklenirken çift '/' oluşmaz. Durum anahtarı da budur.
            var url = target.Url.TrimEnd('/');
            switch (target.Type)
            {
                case TargetType.Primary:
                    destinations.Add(url);
                    weights.Add(target.Weight);
                    break;
                case TargetType.FailoverOnly:
                    failoverUrls.Add(url);
                    break;
            }
        }

        if (destinations.Count == 0)
        {
            throw new ArgumentException("Upstream has no primary target.", nameof(upstream));
        }

        // Hata yolunda kayda anahtar eklenmesin diye durumlar denetimlerden sonra alınır.
        var clientKey = CreateClientKey(proxyId, upstream.Connection, truststores);
        var primaries = destinations.ConvertAll(url => states.GetOrAdd(proxyId, url));
        var failovers = failoverUrls.ConvertAll(url => (url, states.GetOrAdd(proxyId, url)));
        var balancer = LoadBalancerFactory.Create(upstream.LoadBalancing, weights, random);
        return new UpstreamRuntime(proxyId, [.. destinations], [.. primaries], [.. failovers],
            TargetPolicy.Resolve(upstream), ResolvedActiveHealthCheck.Resolve(upstream.HealthCheck?.Active), balancer,
            clientKey, upstream.Connection?.HttpVersion ?? BackendHttpVersion.Auto, RetryPolicy.Resolve(upstream.Retry),
            upstream.CircuitBreaker?.FailureStatuses is { } failureStatuses
                ? StatusCodeSet.Create(failureStatuses)
                : default,
            states.GetOrAddProxy(proxyId), upstream.MaxConcurrentRequests ?? UpstreamDefaults.MaxConcurrentRequests);
    }

    /// <summary>
    /// Bağlantı ayarlarından profil anahtarını kurar; varsayılanlar <see cref="UpstreamDefaults"/>'tandır.
    /// <c>pool: none</c> havuz ömrünü sıfırlar (bağlantı yeniden kullanılmaz), <c>pool: dedicated</c> anahtara proxy
    /// kimliğini ekler, <c>truststore</c> adı <paramref name="truststores"/>'taki paketi güven paketi yapar. Varsayılan
    /// değerli genel havuz profili <see cref="HttpClientKey.Default"/>'a eşittir.
    /// </summary>
    /// <exception cref="InvalidOperationException">Truststore adı <paramref name="truststores"/>'ta yok.</exception>
    internal static HttpClientKey CreateClientKey(string proxyId, ConnectionSettings? connection,
        IReadOnlyDictionary<string, CertificateBundle>? truststores = null)
    {
        if (connection is null)
        {
            return HttpClientKey.Default;
        }

        CertificateBundle? truststore = null;
        if (connection.Truststore is { } name
            && (truststores is null || !truststores.TryGetValue(name, out truststore)))
        {
            throw new InvalidOperationException("A validated truststore reference could not be resolved.");
        }

        var options = new OutboundHandlerOptions
        {
            ConnectTimeout =
                TimeSpan.FromSeconds(connection.ConnectTimeoutSeconds ?? UpstreamDefaults.ConnectTimeoutSeconds),
            PooledConnectionLifetime = connection.Pool == ConnectionPoolType.None
                ? TimeSpan.Zero
                : OutboundHandlerOptions.Default.PooledConnectionLifetime,
            MaxAutomaticRedirections = connection.MaxRedirects ?? UpstreamDefaults.MaxRedirects,
            Truststore = truststore,
        };
        return new HttpClientKey(options, connection.Pool == ConnectionPoolType.Dedicated ? proxyId : null);
    }

    private bool TryLeasePrimary(int index, in TargetPolicy policy, DateTimeOffset now, out TargetLease lease)
    {
        var state = _primaries[index];
        var permit = state.TryAcquire(policy, now);
        if (permit == TargetPermit.Denied)
        {
            lease = default;
            return false;
        }

        lease = new TargetLease(this, state, _destinations[index], index, permit);
        return true;
    }
}

/// <summary>
/// Aktif health check'in varsayılanları <see cref="UpstreamDefaults"/>'tan çözülmüş ayarları (FR-2.5). Eşitlik değer
/// eşitliğidir: takasta eşit ayarlı hedefin yoklama döngüsü korunur. Doğrulama <paramref name="Timeout"/>'un
/// <paramref name="Interval"/>'dan kısa olmasını sağlar.
/// </summary>
/// <param name="Path">Hedef URL'sine dize olarak eklenen yoklama yolu; sorgu dizesi dahildir.</param>
/// <param name="Interval">İki yoklama arasındaki süre; ilk yoklama döngü kurulduktan bu süre sonradır.</param>
/// <param name="Timeout">Tek yoklamanın zaman aşımı.</param>
/// <param name="UnhealthyThreshold">Sağlıklı hedefi sağlıksız sayan ardışık başarısız yoklama sayısı.</param>
/// <param name="HealthyThreshold">Sağlıksız hedefi yeniden sağlıklı sayan ardışık başarılı yoklama sayısı.</param>
internal sealed record ResolvedActiveHealthCheck(
    string Path,
    TimeSpan Interval,
    TimeSpan Timeout,
    int UnhealthyThreshold,
    int HealthyThreshold)
{
    /// <summary>Ayar yoksa null döner; yazılmayan alanlar varsayılanı alır.</summary>
    public static ResolvedActiveHealthCheck? Resolve(ActiveHealthCheckSettings? active) => active is null
        ? null
        : new ResolvedActiveHealthCheck(
            active.Path,
            TimeSpan.FromSeconds(active.IntervalSeconds ?? UpstreamDefaults.ActiveIntervalSeconds),
            TimeSpan.FromSeconds(active.TimeoutSeconds ?? UpstreamDefaults.ActiveTimeoutSeconds),
            active.UnhealthyThreshold ?? UpstreamDefaults.ActiveUnhealthyThreshold,
            active.HealthyThreshold ?? UpstreamDefaults.ActiveHealthyThreshold);
}
