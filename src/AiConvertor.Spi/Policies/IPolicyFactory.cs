using System.Collections.ObjectModel;
using System.Text.Json;
using AiConvertor.Core.Configuration;

namespace AiConvertor.Spi.Policies;

/// <summary><see cref="IPolicyFactory.Create"/>'e verilen kullanım yeri bilgisi. Değerleri Gateway üretir.</summary>
/// <remarks>
/// Konumsal record değil, <c>required init</c> özellikli sealed sınıftır: isteğe bağlı yeni <c>init</c> özelliği
/// sonradan Minor artışla eklenebilir.
/// </remarks>
public sealed class PolicyCreateContext
{
    private readonly IReadOnlyDictionary<string, IReadOnlyList<ReadOnlyMemory<byte>>> _truststores =
        ReadOnlyDictionary<string, IReadOnlyList<ReadOnlyMemory<byte>>>.Empty;

    /// <summary>Snapshot'taki politika kimliği.</summary>
    public required string PolicyId { get; init; }

    /// <summary>Politikanın bağlı olduğu proxy'nin kimliği.</summary>
    public required string ProxyId { get; init; }

    /// <summary>
    /// Revizyonlar arası kararlı çalışma durumu kapsamı; biçimi <c>p/&lt;proxyId&gt;/&lt;policyId&gt;</c>'dir.
    /// Snapshot takasından etkilenmemesi gereken durum (sayaç, eşzamanlılık) bu anahtarla süreç geneli depolarda
    /// tutulur; politika örneği her derlemede yeniden kurulur.
    /// </summary>
    public required string ScopeKey { get; init; }

    /// <summary>
    /// Ortamın truststore'ları (SPI 1.3, K-031 (d)): ad → sertifikaların DER baytları, PEM sırasıyla. Adlar ordinal
    /// karşılaştırılır. Truststore'u olmayan snapshot'ta boştur; null olmaz (null atanırsa boş sözlük olur). Politika
    /// config'inin ayrılmış <c>truststore</c> alanı bu sözlükteki bir adı anar.
    /// </summary>
    public IReadOnlyDictionary<string, IReadOnlyList<ReadOnlyMemory<byte>>> Truststores
    {
        get => _truststores;
        init => _truststores = value ?? ReadOnlyDictionary<string, IReadOnlyList<ReadOnlyMemory<byte>>>.Empty;
    }

    /// <summary>
    /// Politikanın bağlı olduğu proxy'nin anahtarı (SPI 1.4, K-034 (g)); proxy'nin <c>proxy_key</c>'i yoksa null. Proxy'nin,
    /// endpoint'lerinin ve proxy'nin andığı global politikaların bütün kullanım yerleri aynı değeri alır.
    /// </summary>
    public PolicyProxyKey? ProxyKey { get; init; }

    /// <summary>
    /// Derlenen snapshot'ın ortamının adı (SPI 1.5, K-031 (b) 6cM2-1 notu); Gateway <c>environment.name</c>'den doldurur.
    /// Politika ortamı kurulumda alır: istek, başladığı revizyonun ortamıyla değerlendirilir (MR-4, MR-14). Kodla kurulan
    /// bağlamda null olabilir; ortama dayanan fabrika null ya da boş değeri <see cref="IPolicyFactory.Create"/>'te
    /// reddeder (fail-closed).
    /// </summary>
    public string? Environment { get; init; }
}

/// <summary>
/// <see cref="IPolicyFactory.Validate(JsonElement, string, PolicyValidationContext)"/>'e verilen ortam bilgisi (SPI 1.4,
/// K-031 (d), K-020). Kontrol düzlemi dağıtımda ve Worker derlemede aynı veriyi aynı Core kuralıyla kurar.
/// </summary>
/// <remarks>
/// Salt okunurdur ve bir doğrulama boyunca politikalar arasında paylaşılır: fabrika onu saklamaz ve değiştirmez; değiştirmenin
/// sonucu tanımsızdır. Derlenmiş yapılarla (<see cref="PolicyCreateContext.Truststores"/>) paylaşılmaz.
/// </remarks>
public sealed class PolicyValidationContext
{
    private readonly IReadOnlyDictionary<string, IReadOnlyList<ReadOnlyMemory<byte>>> _truststores =
        ReadOnlyDictionary<string, IReadOnlyList<ReadOnlyMemory<byte>>>.Empty;

    /// <summary>
    /// Ortamın truststore'ları: ad → sertifikaların DER baytları, PEM sırasıyla; biçimi
    /// <see cref="PolicyCreateContext.Truststores"/>'unkiyle aynıdır. Truststore'u olmayan snapshot'ta boştur; null olmaz
    /// (null atanırsa boş sözlük olur). Sözlük kökü olmayan paketler de içerebilir: kök güvencesi yalnız politika
    /// config'inin ayrılmış <c>truststore</c> alanının dize değerinin andığı pakete aittir (Core doğrular).
    /// </summary>
    public IReadOnlyDictionary<string, IReadOnlyList<ReadOnlyMemory<byte>>> Truststores
    {
        get => _truststores;
        init => _truststores = value ?? ReadOnlyDictionary<string, IReadOnlyList<ReadOnlyMemory<byte>>>.Empty;
    }
}

/// <summary>Bir politika türünün fabrikası (FR-4.1). DI tekilidir.</summary>
/// <remarks>
/// Kurucu yalnız her host'ta bulunan servisleri zorunlu alır (<see cref="TimeProvider"/>, <c>ILogger&lt;T&gt;</c>,
/// <see cref="IServiceProvider"/>). Çalışma servisleri (ör. <c>ICounterStore</c>) <see cref="Create"/> sırasında
/// <see cref="IServiceProvider"/>'dan çözülür.
/// </remarks>
public interface IPolicyFactory
{
    /// <summary>
    /// Snapshot'taki tür adı: 1–64 karakter, yalnız ASCII <c>[a-z0-9-]</c>; süreçte benzersizdir (Gateway kaydı zorlar).
    /// </summary>
    string Type { get; }

    /// <summary>Türün kategorisi; hat içindeki konumunu belirler.</summary>
    PolicyCategory Category { get; }

    /// <summary>Tür düzeyinde gövde erişim bildirimi; türün örneklerinin erişebileceği üst sınırdır.</summary>
    PolicyBodyAccess BodyAccess { get; }

    /// <summary>Politika yapılandırmasını doğrular. Boş liste geçerli demektir.</summary>
    /// <param name="config"><c>${VAR}</c>'ı çözülmüş yapılandırma; nesne olduğu Core doğrulamasında denetlenmiştir.</param>
    /// <param name="configPath"><paramref name="config"/>'in JSON yolu (ör. <c>$.proxies[0].policies[1].config</c>).</param>
    /// <remarks>
    /// Dönen her hatanın <see cref="ConfigError.Path"/>'i <paramref name="configPath"/> ile başlar, kodu
    /// <see cref="ConfigErrorCodes"/>'tandır ve mesajı değer içermeyen sabit İngilizce metindir. İstisna fırlatmamalı
    /// ve çalışma servisi gerektirmemelidir: kontrol düzlemi aynı doğrulamayı deploy anında çalıştırır.
    /// </remarks>
    IReadOnlyList<ConfigError> Validate(JsonElement config, string configPath);

    /// <summary>
    /// Politika yapılandırmasını ortam bilgisiyle doğrular (SPI 1.4). Kontrol düzlemi ve Gateway yalnız bu biçimi çağırır.
    /// Varsayılan uygulama bağlamı kullanmaz ve <see cref="Validate(JsonElement, string)"/>'i çağırır: 1.3 eklentisi
    /// yeniden derlenmeden aynı sonucu verir.
    /// </summary>
    /// <param name="config"><c>${VAR}</c>'ı çözülmüş yapılandırma; nesne olduğu Core doğrulamasında denetlenmiştir.</param>
    /// <param name="configPath"><paramref name="config"/>'in JSON yolu.</param>
    /// <param name="context">Ortam bilgisi; salt okunurdur ve saklanmaz.</param>
    /// <remarks>Hata, istisna ve servis kuralları <see cref="Validate(JsonElement, string)"/>'inkilerle aynıdır.</remarks>
    IReadOnlyList<ConfigError> Validate(JsonElement config, string configPath, PolicyValidationContext context) =>
        Validate(config, configPath);

    /// <summary>
    /// Politika örneğini kurar; yalnız <see cref="Validate(JsonElement, string, PolicyValidationContext)"/>'in boş
    /// döndürdüğü yapılandırma için çağrılır.
    /// </summary>
    /// <remarks>İstisna fırlatır ya da null dönerse snapshot <c>snapshot_compile_failed</c> ile reddedilir.</remarks>
    IPolicy Create(JsonElement config, PolicyCreateContext context);
}
