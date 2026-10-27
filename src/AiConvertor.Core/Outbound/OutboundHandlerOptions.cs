using AiConvertor.Core.Security;

namespace AiConvertor.Core.Outbound;

/// <summary>
/// Outbound Guard handler'ının ayarlanabilen tek alanları (docs/mimari.md §7). ConnectCallback, proxy, çerez,
/// sıkıştırma çözme, <c>ActivityHeadersPropagator</c>, HTTP/3 reddi ve AIA/iptal ayarları ayarlanamaz. Aralıklar
/// <see cref="OutboundGuard.CreateHandler(OutboundHandlerOptions)"/>'da denetlenir.
/// Değişmez: bütün alanlar değer eşitliklidir; Gateway istemci önbelleğinin anahtarıdır (K-018). TLS kimliği ve güveni
/// nesne başvurusuyla değil, değer eşitlikli bir kimlikle eklenir (ör. <see cref="CertificateBundle"/>).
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
    /// İzlenecek en çok yönlendirme sayısı; 0–20. 0, yönlendirmenin izlenmediği anlamına gelir. Yönlendirme yalnız
    /// aynı origin'e (şema, host, port) izlenir.
    /// </summary>
    public int MaxAutomaticRedirections { get; init; }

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
}
