using AiConvertor.Core.Security;

namespace AiConvertor.Core.Outbound;

/// <summary>
/// Outbound Guard handler'ının ayarlanabilen tek alanları (docs/mimari.md §7). ConnectCallback, proxy, çerez,
/// sıkıştırma çözme, <c>ActivityHeadersPropagator</c>, HTTP/3 reddi ve AIA/iptal ayarları ayarlanamaz. Aralıklar
/// <see cref="OutboundGuard.CreateHandler(OutboundHandlerOptions)"/>'da denetlenir.
/// Değişmez: bütün alanlar değer eşitliklidir; Gateway istemci önbelleğinin anahtarıdır (K-018). TLS kimliği ve güveni
/// nesne başvurusuyla değil, değer eşitlikli bir kimlikle eklenir (<see cref="CertificateBundle"/>,
/// <see cref="OutboundClientIdentity"/>); origin listesi de değer eşitlikli bir kümedir (<see cref="OutboundOriginSet"/>).
/// </summary>
public sealed record OutboundHandlerOptions
{
    internal static readonly TimeSpan MinConnectTimeout = TimeSpan.FromSeconds(1);
    internal static readonly TimeSpan MaxConnectTimeout = TimeSpan.FromSeconds(60);

    // Kural değişikliği havuzdaki bağlantılara en geç bu sürede yansır; daha uzun ömür buna izin vermezdi.
    internal static readonly TimeSpan MaxPooledConnectionLifetime = TimeSpan.FromMinutes(2);

    internal const int MaxRedirections = 20;

    /// <summary>
    /// Varsayılan seçenekler: 5 sn bağlantı zaman aşımı, 2 dk havuz ömrü, yönlendirme izlenmez, güven sistem köklerinden.
    /// </summary>
    public static OutboundHandlerOptions Default { get; } = new();

    /// <summary>TCP bağlantısının kurulma süresi sınırı; 1–60 sn.</summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Havuzdaki bağlantının en çok ömrü; 0–2 dk. 0, bağlantının yeniden kullanılmadığı anlamına gelir.</summary>
    public TimeSpan PooledConnectionLifetime { get; init; } = MaxPooledConnectionLifetime;

    /// <summary>
    /// İzlenecek en çok yönlendirme sayısı; 0–20. 0, yönlendirmenin izlenmediği anlamına gelir. Yönlendirme varsayılan
    /// olarak yalnız aynı origin'e (şema, host, port) izlenir; <see cref="RedirectOrigins"/> yazılan origin'leri ekler.
    /// </summary>
    public int MaxAutomaticRedirections { get; init; }

    /// <summary>
    /// Aynı origin'e yönlendirmede (301, 302, 303, 307 ve 308) metot, gövde ve içerik başlıkları korunur (K-041 (i)).
    /// Gövdenin baytlarını çağıran <see cref="OutboundGuard.ReplayBody"/> ile verir; gövdeli istekte anahtar yoksa 3xx
    /// olduğu gibi döner. false ise 303 ve POST'ta 301/302 GET'e çevrilir, gövdeli 307/308 izlenmez. Bileşen kanalı bu
    /// alanı kabul etmez (<see cref="OutboundGuard.ValidateComponentOptions"/>).
    /// </summary>
    public bool PreserveRedirectMethod { get; init; }

    /// <summary>
    /// Yönlendirmenin izlenebildiği farklı origin'ler (K-041 (k)); null ise yalnız aynı origin izlenir.
    /// </summary>
    /// <remarks>
    /// <list type="bullet">
    /// <item>Farklı origin'e yalnız gövdesiz GET ya da HEAD isteği, kapalı bir başlık izin listesiyle gider (K-041 (l)).
    /// Bırakılan gövde ve başlıklar zincirin sonraki adımında geri gelmez.</item>
    /// <item><c>https</c> → <c>http</c>, <c>//host</c> başvurusu ve userinfo taşıyan <c>Location</c> izlenmez. Özgün origin'e
    /// dönüş de listede olmayı ister.</item>
    /// <item><see cref="ClientIdentity"/> ile birlikte verilemez: kimlik üçüncü tarafa sunulurdu. Bileşen kanalı bu alanı
    /// kabul etmez (<see cref="OutboundGuard.ValidateComponentOptions"/>).</item>
    /// </list>
    /// </remarks>
    public OutboundOriginSet? RedirectOrigins { get; init; }

    /// <summary>
    /// Operatörün güven paketi (K-031 (d), K-018 M6b notu); null ise güven sistem köklerinden gelir. En çok 32 sertifika.
    /// </summary>
    /// <remarks>
    /// <list type="bullet">
    /// <item>Paketin kendinden imzalı sertifikaları güven çapasıdır; bu durumda sistem kökleri kullanılmaz. Diğerleri yalnız
    /// zincir kurmaya yarar.</item>
    /// <item>Pakette kendinden imzalı sertifika yoksa sistem kökleri kullanılır ve paket ara sertifika deposu olur.</item>
    /// <item>Kendinden imzalı olmayan sertifika hiçbir platformda güven çapası olmaz. AIA indirmesi ve iptal denetimi kapalı
    /// kalır.</item>
    /// <item>Bileşen kanalı bu alanı kabul etmez (<see cref="OutboundGuard.ValidateComponentOptions"/>).</item>
    /// </list>
    /// </remarks>
    public CertificateBundle? Truststore { get; init; }

    /// <summary>
    /// Sunucuya sunulan istemci kimliği (upstream mTLS; K-041 (b)); null ise sertifika sunulmaz. Kimliği handler bırakmaz.
    /// Bırakılmış kimlikle istek gönderilmez (<see cref="OutboundClientIdentityException"/>). Bileşen kanalı bu alanı kabul
    /// etmez (<see cref="OutboundGuard.ValidateComponentOptions"/>).
    /// </summary>
    public OutboundClientIdentity? ClientIdentity { get; init; }
}
