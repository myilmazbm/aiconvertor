using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Errors;
using AiConvertor.Core.Security;
using AiConvertor.Policies.Configuration;
using AiConvertor.Spi.Policies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace AiConvertor.Policies.Authentication;

/// <summary>
/// <c>mtls</c>: HTTPS trafik dinleyicisinde TLS el sıkışmasında sunulan istemci sertifikasını ortamın truststore'una karşı
/// doğrular (FR-4.1 mTLS, FR-17.4; docs/politikalar.md "mtls"). Yapılandırma yalnız truststore adını taşır.
/// </summary>
/// <remarks>Kurucu kuralı <see cref="ApiKeyPolicyFactory"/>'dekiyle aynıdır.</remarks>
internal sealed class MtlsPolicyFactory(IServiceProvider services) : IPolicyFactory
{
    private const string TruststoreField = "truststore";
    private const string RootlessMessage = "The truststore must contain a self-signed root certificate.";

    public string Type => "mtls";

    public PolicyCategory Category => PolicyCategory.Security;

    public PolicyBodyAccess BodyAccess => PolicyBodyAccess.None;

    public IReadOnlyList<ConfigError> Validate(JsonElement config, string configPath) =>
        Read(config, configPath, out _).Errors;

    /// <summary>
    /// Şema kuralları ve kök kuralı (SPI 1.4, K-031 (d) seçenek B): <c>truststore</c>'un bağlamda andığı paket en az bir
    /// kendinden imzalı sertifika taşımalıdır, aksi <c>invalid_value</c> (<c>&lt;configPath&gt;.truststore</c>). Core'un
    /// ayrılmış alan kuralı aynı sonucu daha önce verir; bu denetim savunma katmanıdır.
    /// </summary>
    public IReadOnlyList<ConfigError> Validate(JsonElement config, string configPath, PolicyValidationContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var reader = Read(config, configPath, out var name);
        if (reader.HasErrors)
        {
            return reader.Errors;
        }

        if (!TryCreateTrust(context.Truststores, name!, out var anchors, out var intermediates))
        {
            return [new ConfigError(configPath + "." + TruststoreField, ConfigErrorCodes.InvalidValue, RootlessMessage)];
        }

        Release(anchors);
        Release(intermediates);
        return [];
    }

    public IPolicy Create(JsonElement config, PolicyCreateContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (Read(config, "$", out var name).HasErrors)
        {
            throw new InvalidOperationException("Policy config is invalid.");
        }

        // Ad ve kök doğrulamada denetlenir; derlemede tutmazsa kurulum fail-closed durur.
        if (!TryCreateTrust(context.Truststores, name!, out var anchors, out var intermediates))
        {
            throw new InvalidOperationException("The truststore is not defined or has no self-signed root certificate.");
        }

        // Ara sertifikaların hepsi kullanılır (truststore en çok 32; RFC 5280 §6.1.3 (a)(2)).
        return new MtlsPolicy([.. anchors], [.. intermediates], services.GetRequiredService<TimeProvider>());
    }

    // Kök kuralının tek uygulaması; Validate ve Create çağırır. Ad bağlamda yoksa, paket okunamıyorsa ya da kendinden imzalı
    // sertifika taşımıyorsa false (K-031 (d): istemci doğrulaması sistem köklerine dayanmaz). Başarıda örneklerin dispose'u
    // çağırandadır; başarısızlıkta burada bırakılır.
    private static bool TryCreateTrust(
        IReadOnlyDictionary<string, IReadOnlyList<ReadOnlyMemory<byte>>> truststores,
        string name,
        [NotNullWhen(true)] out X509Certificate2Collection? anchors,
        [NotNullWhen(true)] out X509Certificate2Collection? intermediates)
    {
        anchors = null;
        intermediates = null;
        if (!truststores.TryGetValue(name, out var certificates))
        {
            return false;
        }

        CertificateBundle bundle;
        try
        {
            bundle = CertificateBundle.FromDer(certificates);
        }
        catch (ArgumentException)
        {
            // Null, boş, 32'den uzun ya da sertifika olmayan öğeli liste: bağlamı kuran Core bunu vermez (fail-closed).
            return false;
        }

        bundle.CreateTrust(out var roots, out var others);
        if (roots.Count == 0)
        {
            Release(others);
            return false;
        }

        anchors = roots;
        intermediates = others;
        return true;
    }

    private static void Release(X509Certificate2Collection certificates)
    {
        foreach (var certificate in certificates)
        {
            certificate.Dispose();
        }
    }

    private static PolicyConfigReader Read(JsonElement config, string path, out string? truststore)
    {
        var reader = new PolicyConfigReader();
        truststore = null;
        if (reader.BeginObject(config, path, [TruststoreField]))
        {
            truststore = reader.ReadString(config, path, TruststoreField, null, static _ => null);
        }

        return reader;
    }
}

/// <summary>
/// Karar sırası: istemci sertifikası yok → 401 <c>ERR-405</c>; sertifika truststore'un bir köküne <see cref="TimeProvider"/>
/// saatiyle, yalnız truststore'un ara sertifikalarıyla zincirlenmiyor, yaprakta clientAuth EKU'su yok ya da yaprak zayıf
/// algoritma taşıyor → 401 <c>ERR-406</c>. Retler <c>WWW-Authenticate</c> taşımaz; tüketici bağlanmaz (K-031 (j)).
/// </summary>
/// <remarks>
/// Sonuç bağlantı başına bir kez hesaplanır: Kestrel <c>Connection.ClientCertificate</c>'i bağlantı başına bir kez kurar ve
/// aynı bağlantının bütün istekleri (HTTP/2'nin eşzamanlı akışları dahil) aynı örneği görür. Anahtar bu örnektir ve tablo
/// zayıf başvurudur; bağlantı kapanınca girdi örnekle birlikte toplanır. Revizyon takasında politika yeniden kurulduğu için
/// tablo da yenilenir. <c>IConnectionItemsFeature</c> kullanılmaz: eşzamanlı yazmaya karşı güvenli değildir. Olumlu sonuç
/// zincirin en erken bitişine dek geçerlidir (6bG-3): ara sertifika ya da kök yapraktan önce biterse aynı bağlantının
/// sonraki isteği 401 <c>ERR-406</c> alır.
/// </remarks>
internal sealed class MtlsPolicy : IPolicy
{
    private static readonly PolicyOutcome Missing = PolicyOutcome.Reject(GatewayErrors.ClientCertificateRequired);
    private static readonly PolicyOutcome Invalid = PolicyOutcome.Reject(GatewayErrors.InvalidClientCertificate);

    private readonly X509Certificate2[] _anchors;
    private readonly X509Certificate2[] _intermediates;
    private readonly TimeProvider _timeProvider;
    private readonly ConditionalWeakTable<X509Certificate2, Lazy<Verdict>> _verdicts = new();

    // Geri çağrı bir kez kurulur; istek yolunda yalnız tabloda olmayan bağlantı için çağrılır.
    private readonly ConditionalWeakTable<X509Certificate2, Lazy<Verdict>>.CreateValueCallback _create;
    private int _chainVerifications;

    internal MtlsPolicy(X509Certificate2[] anchors, X509Certificate2[] intermediates, TimeProvider timeProvider)
    {
        _anchors = anchors;
        _intermediates = intermediates;
        _timeProvider = timeProvider;

        // Tablo yarışta geri çağrıyı birden çok kez çalıştırabilir ama yalnız bir Lazy yayımlar; zincir o Lazy'de bir
        // kez kurulur (aynı bağlantının eşzamanlı akışları da bekler).
        _create = certificate => new Lazy<Verdict>(() => Verify(certificate), LazyThreadSafetyMode.ExecutionAndPublication);
    }

    /// <summary>Zincir doğrulamasının çalıştığı kez (test gözlemi).</summary>
    internal int ChainVerifications => Volatile.Read(ref _chainVerifications);

    public ValueTask<PolicyOutcome> OnRequestAsync(PolicyContext context, CancellationToken cancellationToken) =>
        new(Authenticate(context.HttpContext));

    private PolicyOutcome Authenticate(HttpContext httpContext)
    {
        // Yeniden el sıkışma istenmez (GetClientCertificateAsync çağrılmaz): sertifika yalnız el sıkışmada sunulur.
        if (httpContext.Connection.ClientCertificate is not { } certificate)
        {
            return Missing;
        }

        // Önbellekteki olumlu sonuç her istekte zincirin geçerlilik aralığıyla yeniden sınanır: uzun ömürlü bağlantı
        // zincirdeki hiçbir sertifikanın süresini aşamaz.
        return _verdicts.GetValue(certificate, _create).Value.IsValidAt(_timeProvider.GetUtcNow())
            ? PolicyOutcome.Continue
            : Invalid;
    }

    private Verdict Verify(X509Certificate2 leaf)
    {
        Interlocked.Increment(ref _chainVerifications);

        // Anahtar ve imza algoritması zincir kurulduktan sonra, yalnız sabitlenmiş köke zincirlenen yaprakta okunur (K-023).
        if (!PinnedChain.VerifyWithIntermediates(leaf, _anchors, _intermediates, _timeProvider.GetUtcNow(),
                CertificateUsages.ClientAuthOid, out var validUntil)
            || CertificatePolicy.IsWeak(leaf))
        {
            return Verdict.Untrusted;
        }

        return new Verdict(leaf.NotBefore.ToUniversalTime(), validUntil.UtcDateTime);
    }

    /// <summary>
    /// Bağlantının sonucu: UTC geçerlilik aralığı, yaprağın NotBefore'undan (dahil) zincir öğelerinin en erken NotAfter'ına
    /// (hariç) dek (PinnedChain kuralı).
    /// </summary>
    private sealed class Verdict(DateTime notBefore, DateTime notAfter)
    {
        /// <summary>Hiçbir anda geçerli olmayan sonuç.</summary>
        internal static Verdict Untrusted { get; } = new(DateTime.MaxValue, DateTime.MinValue);

        internal bool IsValidAt(DateTimeOffset now)
        {
            var utc = now.UtcDateTime;
            return utc >= notBefore && utc < notAfter;
        }
    }
}
