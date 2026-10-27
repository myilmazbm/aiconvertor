using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AiConvertor.Core.Security;

/// <summary>
/// Değişmez, değer eşitlikli sertifika paketi (K-031 (d), K-018 M6b notu): operatörün güven paketi ya da bir zincir.
/// Kimlik sertifikaların DER baytlarından ve sırasından türetilir; nesne başvurusu kullanılmaz. Paket sertifika nesnesi
/// tutmaz: <see cref="CreateCollection"/> ve <see cref="CreateTrust"/> her çağrıda yeni örnekler üretir.
/// </summary>
public sealed class CertificateBundle : IEquatable<CertificateBundle>
{
    /// <summary>Sertifika başına izin verilen en çok PEM karakteri; metnin tamamı <c>maxCertificates × 8 192</c>'yi aşamaz.</summary>
    public const int MaxPemCharsPerCertificate = 8_192;

    /// <summary>Bir paketin en çok sertifika sayısı; truststore paketlerinin de sınırıdır (docs/snapshot-bicimi.md).</summary>
    public const int MaxCertificates = 32;

    private const string CertificateLabel = "CERTIFICATE";

    private readonly ReadOnlyMemory<byte>[] _certificates;

    // Kimlik özetinin ilk 4 baytı; kurucuda bir kez hesaplanır, eşitlik ve özet kodu ayırma yapmaz.
    private readonly int _hashCode;

    /// <summary>Doğrulanmış DER kopyalarından kurar; sayı ve içerik denetimi çağırandadır.</summary>
    internal CertificateBundle(ReadOnlyMemory<byte>[] certificates)
    {
        _certificates = certificates;
        Certificates = Array.AsReadOnly(certificates);
        Identity = ComputeIdentity(certificates, out _hashCode);
    }

    /// <summary>Sertifikaların DER kopyaları, PEM sırasıyla.</summary>
    public IReadOnlyList<ReadOnlyMemory<byte>> Certificates { get; }

    /// <summary>Sertifika sayısı.</summary>
    public int Count => _certificates.Length;

    /// <summary>
    /// Kimlik: sertifika başına SHA-256 özetlerinin sıralı birleşiminin SHA-256'sı, küçük harf hex (64 karakter). Aynı
    /// sertifikalar farklı sırada farklı kimlik verir.
    /// </summary>
    public string Identity { get; }

    /// <summary>
    /// Yalnız <c>CERTIFICATE</c> bloklarından oluşan PEM'i okur. Girdi yüzünden istisna fırlatılmaz; şunlarda false döner:
    /// başka etiketli blok, bloklar arasında boşluk dışı metin, hiç blok olmaması ya da <paramref name="maxCertificates"/>'ten
    /// fazla blok, <c>maxCertificates × <see cref="MaxPemCharsPerCertificate"/></c> karakteri aşan metin, bozuk base64 ve
    /// sertifika olarak açılamayan DER.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="pem"/> null.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxCertificates"/> 1–32 dışında (programlama hatası).</exception>
    public static bool TryParse(string pem, int maxCertificates, [NotNullWhen(true)] out CertificateBundle? bundle)
    {
        ArgumentNullException.ThrowIfNull(pem);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxCertificates, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(maxCertificates, MaxCertificates);
        bundle = null;
        if (pem.Length > maxCertificates * MaxPemCharsPerCertificate)
        {
            return false;
        }

        var certificates = new List<ReadOnlyMemory<byte>>();
        var rest = pem.AsSpan();
        while (PemEncoding.TryFind(rest, out var fields))
        {
            // Bloktan önceki metin boşluk değilse PEM kurala uymaz; bozuk bir blok da burada atlanmış metin olarak kalır.
            if (!rest[..fields.Location.Start].IsWhiteSpace()
                || !rest[fields.Label].Equals(CertificateLabel, StringComparison.Ordinal)
                || certificates.Count == maxCertificates)
            {
                return false;
            }

            var der = new byte[fields.DecodedDataLength];
            if (!Convert.TryFromBase64Chars(rest[fields.Base64Data], der, out var written)
                || written != der.Length
                || !IsCertificate(der))
            {
                return false;
            }

            certificates.Add(der);
            rest = rest[fields.Location.End..];
        }

        if (certificates.Count == 0 || !rest.IsWhiteSpace())
        {
            return false;
        }

        bundle = new CertificateBundle([.. certificates]);
        return true;
    }

    /// <summary>DER listesinden paket kurar; baytlar kopyalanır.</summary>
    /// <exception cref="ArgumentNullException"><paramref name="certificates"/> null.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Sertifika sayısı 1–32 dışında.</exception>
    /// <exception cref="ArgumentException">Bir öğe sertifika olarak açılamayan DER.</exception>
    public static CertificateBundle FromDer(IEnumerable<ReadOnlyMemory<byte>> certificates)
    {
        ArgumentNullException.ThrowIfNull(certificates);
        var copies = new List<ReadOnlyMemory<byte>>();
        foreach (var certificate in certificates)
        {
            if (copies.Count == MaxCertificates)
            {
                throw new ArgumentOutOfRangeException(nameof(certificates), "A certificate bundle holds at most 32 certificates.");
            }

            var der = certificate.ToArray();
            if (!IsCertificate(der))
            {
                throw new ArgumentException("Every element must be a DER encoded X.509 certificate.", nameof(certificates));
            }

            copies.Add(der);
        }

        if (copies.Count == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(certificates), "A certificate bundle holds at least one certificate.");
        }

        return new CertificateBundle([.. copies]);
    }

    /// <summary>Sertifikaların yeni örnekleri, PEM sırasıyla; örneklerin dispose'u çağırandadır.</summary>
    public X509Certificate2Collection CreateCollection()
    {
        var collection = new X509Certificate2Collection();
        foreach (var certificate in Load())
        {
            collection.Add(certificate);
        }

        return collection;
    }

    /// <summary>
    /// Güven ayrımı (K-031 (d)): kendinden imzalı (Subject ve Issuer ham baytları eşit) sertifikalar
    /// <paramref name="anchors"/>'a, diğerleri <paramref name="intermediates"/>'e girer. PEM sırası korunur; örnekler yenidir
    /// ve dispose'ları çağırandadır.
    /// </summary>
    public void CreateTrust(out X509Certificate2Collection anchors, out X509Certificate2Collection intermediates)
    {
        anchors = [];
        intermediates = [];
        foreach (var certificate in Load())
        {
            (CertificatePolicy.IsSelfSigned(certificate) ? anchors : intermediates).Add(certificate);
        }
    }

    /// <inheritdoc/>
    public bool Equals(CertificateBundle? other) =>
        ReferenceEquals(this, other)
        || (other is not null && _hashCode == other._hashCode
            && string.Equals(Identity, other.Identity, StringComparison.Ordinal));

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as CertificateBundle);

    /// <inheritdoc/>
    public override int GetHashCode() => _hashCode;

    /// <summary>Sayıyı ve kimliğin ilk 16 hex karakterini yazar; DER ya da PEM yazılmaz.</summary>
    public override string ToString() =>
        string.Create(CultureInfo.InvariantCulture, $"CertificateBundle {{ Count = {Count}, Identity = {Identity[..16]} }}");

    // DER yalnız tam bir X.509 sertifikasıysa kabul edilir: yükleyicinin PEM metni ya da sondaki fazlalığı kabul etmesine
    // güvenilmez, açılan sertifikanın baytları girdiye eşit olmalıdır.
    private static bool IsCertificate(byte[] der)
    {
        try
        {
            using var certificate = X509CertificateLoader.LoadCertificate(der);
            return certificate.RawDataMemory.Span.SequenceEqual(der);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static string ComputeIdentity(ReadOnlyMemory<byte>[] certificates, out int hashCode)
    {
        var digests = new byte[certificates.Length * SHA256.HashSizeInBytes];
        for (var i = 0; i < certificates.Length; i++)
        {
            SHA256.HashData(certificates[i].Span, digests.AsSpan(i * SHA256.HashSizeInBytes, SHA256.HashSizeInBytes));
        }

        Span<byte> identity = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(digests, identity);
        hashCode = BinaryPrimitives.ReadInt32BigEndian(identity);
        return Convert.ToHexStringLower(identity);
    }

    // Yükleme baştan doğrulanmış DER'dedir; yine de yarıda kalırsa üretilen örnekler bırakılır.
    private List<X509Certificate2> Load()
    {
        var loaded = new List<X509Certificate2>(_certificates.Length);
        try
        {
            foreach (var der in _certificates)
            {
                loaded.Add(X509CertificateLoader.LoadCertificate(der.Span));
            }

            return loaded;
        }
        catch
        {
            foreach (var certificate in loaded)
            {
                certificate.Dispose();
            }

            throw;
        }
    }
}
