using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AiConvertor.Core.Security;

namespace AiConvertor.Core.Outbound;

/// <summary>
/// Giden bağlantının istemci sertifikası (upstream mTLS; K-041 (b)): TLS'e hazırlanmış yaprak, ara sertifikalar ve bir kez
/// kurulmuş <see cref="SslStreamCertificateContext"/>. <see cref="OutboundHandlerOptions.ClientIdentity"/>'ye verilir.
/// Değer eşitliği zincirin SHA-256 kimliği ile <see cref="Version"/>'dır; nesne istemci önbelleğinin anahtarına girer
/// (K-018).
/// </summary>
/// <remarks>
/// Sahibi kimliği kuran taraftır ve kullanım bitince <see cref="Release"/> çağırır. Handler kimliği bırakmaz: süren el
/// sıkışma handler'dan uzun yaşayabilir (K-030).
/// </remarks>
public sealed class OutboundClientIdentity : IEquatable<OutboundClientIdentity>
{
    private readonly string _chainIdentity;
    private readonly string _leafPrefix;
    private readonly int _hashCode;
    private int _released;

    private OutboundClientIdentity(
        SslStreamCertificateContext context, string chainIdentity, string leafPrefix, long version)
    {
        Context = context;
        Version = version;
        _chainIdentity = chainIdentity;
        _leafPrefix = leafPrefix;
        _hashCode = HashCode.Combine(chainIdentity, version);
    }

    /// <summary>
    /// Kimliğin sürümü. Emekli olmuş malzeme geri gelirse yeni sürümlü kimlik kurulur ve eski handler ile karışmaz
    /// (K-041 (d)).
    /// </summary>
    public long Version { get; }

    /// <summary>Kimlik bırakıldı mı; bırakılmış kimlikle istek gönderilmez.</summary>
    public bool IsReleased => Volatile.Read(ref _released) != 0;

    /// <summary>Hazır bağlam; çevrim dışı kurulmuştur (AIA indirmesi yok).</summary>
    internal SslStreamCertificateContext Context { get; }

    /// <summary>Yaprağı TLS'e hazırlar ve bağlamı kurar.</summary>
    /// <remarks>
    /// Yaprağın sahipliği iki platformda da kimliğe geçer: başarıda <see cref="Release"/>, hatada bu yöntem onu bırakır ve
    /// çağıran ona bir daha dokunmaz. Tek istisna null argümandır. Ara sertifikalar çağıranda kalır.
    /// </remarks>
    /// <param name="leaf">Özel anahtarlı istemci sertifikası.</param>
    /// <param name="intermediates">Ara sertifikalar; yaprakla birlikte en çok <see cref="CertificateBundle.MaxCertificates"/>.</param>
    /// <param name="version">Kimliğin sürümü.</param>
    /// <exception cref="ArgumentNullException">Bir argüman null; yaprak çağıranda kalır.</exception>
    /// <exception cref="ArgumentException">Yaprağın özel anahtarı yok ya da sertifika sayısı sınırı aşıyor.</exception>
    /// <exception cref="CryptographicException">Sertifika okunamadı ya da TLS'e hazırlanamadı.</exception>
    public static OutboundClientIdentity Create(
        X509Certificate2 leaf, X509Certificate2Collection intermediates, long version) =>
        Create(leaf, intermediates, version,
            static (target, additional) => SslStreamCertificateContext.Create(target, additional, offline: true));

    /// <summary>
    /// <see cref="Create(X509Certificate2, X509Certificate2Collection, long)"/>'in bağlam kurucusu verilen biçimi; hazırlıktan
    /// sonraki hatayı yalnız testler onunla üretir (emsal: Gateway <c>ServerTlsIdentity</c>).
    /// </summary>
    internal static OutboundClientIdentity Create(
        X509Certificate2 leaf, X509Certificate2Collection intermediates, long version,
        Func<X509Certificate2, X509Certificate2Collection, SslStreamCertificateContext> createContext)
    {
        ArgumentNullException.ThrowIfNull(leaf);
        ArgumentNullException.ThrowIfNull(intermediates);
        ArgumentNullException.ThrowIfNull(createContext);

        // Bırakılacak örnek: hazırlık yeni örnek üretene kadar özgün yaprak.
        var owned = leaf;
        try
        {
            if (!leaf.HasPrivateKey)
            {
                throw new ArgumentException("The client certificate must have a private key.", nameof(leaf));
            }

            // Zincir özeti hazırlıktan önce hesaplanır: okunamayan sertifika anahtar deposuna yazmadan reddedilir.
            var chain = CertificateBundle.FromDer(
                [leaf.RawDataMemory, .. intermediates.Select(static certificate => certificate.RawDataMemory)]);
            var prefix = Convert.ToHexStringLower(leaf.GetCertHash(HashAlgorithmName.SHA256).AsSpan(0, 8));

            var prepared = TlsCertificates.PrepareForTls(leaf);
            if (!ReferenceEquals(prepared, leaf))
            {
                owned = prepared;
                leaf.Dispose();
            }

            return new OutboundClientIdentity(createContext(prepared, intermediates), chain.Identity, prefix, version);
        }
        catch
        {
            // Hazırlanmış örneğin (Windows) anahtarı depodan da silinir; özgün örnek yalnız dispose edilir.
            TlsCertificates.Release(owned);
            throw;
        }
    }

    /// <summary>
    /// Kimliği bırakır: önce kullanılamaz işaretler, sonra yaprağı (Windows'ta anahtar dosyasıyla) ve bağlamın ara sertifika
    /// kopyalarını bırakır. Bir kez etkilidir.
    /// </summary>
    /// <remarks>
    /// Açık bağlantılar sürer ama yeni istek almaz. Denetimi geçmiş bir istek o anda el sıkışıyor olabilir; bu yüzden kimlik
    /// kullanımdan çıktıktan <see cref="TlsCertificates.RetirementDelay"/> sonra bırakılır.
    /// </remarks>
    public void Release()
    {
        if (Interlocked.Exchange(ref _released, 1) != 0)
        {
            return;
        }

        TlsCertificates.Release(Context.TargetCertificate);
        foreach (var certificate in Context.IntermediateCertificates)
        {
            certificate.Dispose();
        }
    }

    /// <inheritdoc/>
    public bool Equals(OutboundClientIdentity? other) =>
        ReferenceEquals(this, other)
        || (other is not null && _hashCode == other._hashCode && Version == other.Version
            && string.Equals(_chainIdentity, other._chainIdentity, StringComparison.Ordinal));

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as OutboundClientIdentity);

    /// <inheritdoc/>
    public override int GetHashCode() => _hashCode;

    /// <summary>Yalnız yaprağın SHA-256 özetinin ilk 16 hex karakteri; ad ya da PEM yazılmaz.</summary>
    public override string ToString() => _leafPrefix;
}
