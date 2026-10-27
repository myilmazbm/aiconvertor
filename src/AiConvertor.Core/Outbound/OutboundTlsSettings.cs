using System.ComponentModel;
using System.Globalization;
using System.Security.Cryptography.X509Certificates;

namespace AiConvertor.Core.Outbound;

/// <summary>
/// Bileşen kanalının (Agent → kontrol düzlemi iç dinleyicisi) TLS ayar sözleşmesi (K-018 notu, K-023): sabitlenmiş kök
/// kümesi, sunucu sertifikasında aranan URI SAN, istemci sertifikası ve doğrulama saati.
/// <see cref="OutboundGuard.CreateComponentHandler(OutboundTlsSettings)"/>'a verilir.
/// </summary>
/// <remarks>
/// Değer eşitliği yoktur: bileşen kanalı önbelleğe alınmaz, Agent handler'ı bir kez kurar. K-018'deki değer eşitliği
/// Gateway istemci önbelleğinin anahtarı içindir. <see cref="ToString"/> sertifika içeriği yazmaz. İstemci sertifikası iki
/// biçimde verilir: sabit sertifika (<see cref="ForPinnedRootsWithClientCertificate"/>; üretim, K-030) ya da her yeni
/// bağlantıda çağrılan sağlayıcı (<see cref="ForPinnedRoots"/>; testler).
/// </remarks>
public sealed class OutboundTlsSettings
{
    private OutboundTlsSettings(
        X509Certificate2[] roots, string requiredServerUri, Func<X509Certificate2?>? clientCertificateProvider,
        X509Certificate2? fixedClientCertificate, TimeProvider timeProvider)
    {
        Roots = Array.AsReadOnly(roots);
        RequiredServerUri = requiredServerUri;
        ClientCertificateProvider = clientCertificateProvider;
        FixedClientCertificate = fixedClientCertificate;
        TimeProvider = timeProvider;
    }

    /// <summary>Sunucu zincirinin bitmesi gereken kökler; kurulumda kopyalanır.</summary>
    internal IReadOnlyList<X509Certificate2> Roots { get; }

    /// <summary>Sunucu sertifikasının SAN'ında ordinal olarak aranan URI.</summary>
    internal string RequiredServerUri { get; }

    /// <summary>
    /// Temsilcili ayarın sağlayıcısı: her yeni bağlantıda çağrılır; null dönerse istemci sertifikası sunulmaz. Sabit
    /// sertifikalı ayarda null'dur.
    /// </summary>
    internal Func<X509Certificate2?>? ClientCertificateProvider { get; }

    /// <summary>
    /// Sabit sertifikalı ayarın istemci sertifikası; null ise sertifika sunulmaz. Temsilcili ayarda her zaman null'dur.
    /// </summary>
    internal X509Certificate2? FixedClientCertificate { get; }

    /// <summary>Sertifika sürelerinin denetlendiği saat; sistem saati kullanılmaz.</summary>
    internal TimeProvider TimeProvider { get; }

    /// <summary>
    /// Sabitlenmiş kökler ve sabit istemci sertifikasıyla ayar kurar (K-030). Handler sertifikanın TLS bağlamını kurulumda
    /// bir kez kurar; bağlantı başına sertifika seçimi yoktur.
    /// </summary>
    /// <param name="roots">
    /// Güvenilen kökler; en az bir tane, null öğesiz. Liste kopyalanır, sertifikalar kopyalanmaz: kanal kullanıldığı
    /// sürece dispose edilmez.
    /// </param>
    /// <param name="requiredServerUri">Sunucu sertifikasında bulunması gereken URI SAN (ör. kontrol düzlemi URI'si).</param>
    /// <param name="clientCertificate">
    /// <see cref="Security.TlsCertificates.PrepareForTls(X509Certificate2)"/>'ten geçmiş özel anahtarlı istemci sertifikası
    /// ya da null (sertifika sunulmaz). Sahiplik çağırandadır: handler sertifikayı ve bağlamını dispose etmez. Sertifika
    /// handler'dan ve uçuştaki her bağlantı kurulumundan uzun yaşamalıdır; handler'ın dispose'u süren bağlantı kurulumunu
    /// bitirmez (T-M5b-DZ-09, T-M6-DZ-05).
    /// </param>
    /// <param name="timeProvider">Doğrulama saati.</param>
    /// <exception cref="ArgumentNullException"><paramref name="roots"/>, <paramref name="requiredServerUri"/> ya da
    /// <paramref name="timeProvider"/> null.</exception>
    /// <exception cref="ArgumentException">
    /// Kök kümesi boş ya da null öğeli; sunucu URI'si boş; istemci sertifikasının özel anahtarı yok.
    /// </exception>
    public static OutboundTlsSettings ForPinnedRootsWithClientCertificate(
        IReadOnlyList<X509Certificate2> roots, string requiredServerUri, X509Certificate2? clientCertificate,
        TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(roots);
        ArgumentException.ThrowIfNullOrWhiteSpace(requiredServerUri);
        ArgumentNullException.ThrowIfNull(timeProvider);
        var copy = CopyRoots(roots);
        if (clientCertificate is { HasPrivateKey: false })
        {
            throw new ArgumentException("The client certificate must have a private key.", nameof(clientCertificate));
        }

        return new OutboundTlsSettings(copy, requiredServerUri, null, clientCertificate, timeProvider);
    }

    /// <summary>
    /// Sabitlenmiş köklerle ve istemci sertifikası sağlayıcısıyla ayar kurar. Üretim kodu sabit sertifikalı fabrikayı
    /// kullanır (K-030): <see cref="ForPinnedRootsWithClientCertificate"/>. Kök kümesi, 1.0'daki CA rotasyonunda eski ve
    /// yeni kökün birlikte güvenilmesine izin verir.
    /// </summary>
    /// <param name="roots">
    /// Güvenilen kökler; en az bir tane, null öğesiz. Liste kopyalanır, sertifikalar kopyalanmaz: kanal kullanıldığı
    /// sürece dispose edilmez.
    /// </param>
    /// <param name="requiredServerUri">Sunucu sertifikasında bulunması gereken URI SAN (ör. kontrol düzlemi URI'si).</param>
    /// <param name="clientCertificate">
    /// İstemci sertifikası sağlayıcısı; <see cref="Security.TlsCertificates.PrepareForTls(X509Certificate2)"/>'tan geçmiş
    /// özel anahtarlı sertifika ya da null döner.
    /// </param>
    /// <param name="timeProvider">Doğrulama saati.</param>
    /// <exception cref="ArgumentNullException">Bir argüman null.</exception>
    /// <exception cref="ArgumentException">Kök kümesi boş ya da null öğeli; sunucu URI'si boş.</exception>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public static OutboundTlsSettings ForPinnedRoots(
        IReadOnlyList<X509Certificate2> roots, string requiredServerUri, Func<X509Certificate2?> clientCertificate,
        TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(roots);
        ArgumentException.ThrowIfNullOrWhiteSpace(requiredServerUri);
        ArgumentNullException.ThrowIfNull(clientCertificate);
        ArgumentNullException.ThrowIfNull(timeProvider);
        return new OutboundTlsSettings(CopyRoots(roots), requiredServerUri, clientCertificate, null, timeProvider);
    }

    /// <summary>Kök sayısını ve sunucu URI'sini yazar; sertifika içeriği yazılmaz.</summary>
    public override string ToString() =>
        string.Create(CultureInfo.InvariantCulture,
            $"OutboundTlsSettings {{ Roots = {Roots.Count}, RequiredServerUri = {RequiredServerUri} }}");

    private static X509Certificate2[] CopyRoots(IReadOnlyList<X509Certificate2> roots)
    {
        // Kopya: çağıranın listesi sonradan değişirse güven kümesi değişmesin.
        var copy = roots.ToArray();
        if (copy.Length == 0)
        {
            throw new ArgumentException("At least one pinned root certificate is required.", nameof(roots));
        }

        if (Array.IndexOf(copy, null) >= 0)
        {
            throw new ArgumentException("Pinned root certificates must not be null.", nameof(roots));
        }

        return copy;
    }
}
