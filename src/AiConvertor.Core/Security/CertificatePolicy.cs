using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AiConvertor.Core.Security;

/// <summary>
/// Sertifikaların algoritma politikası (M5c kabulü, K-031): bir izin listesidir; listede olmayan her şey zayıftır.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>İmza: sha256/384/512WithRSA, ecdsa-with-SHA256/384/512 ve hash parametresi SHA-256/384/512 olan RSASSA-PSS.
/// Kendinden imzalı sertifikanın imzası denetlenmez: güven çapasıdır, imzası doğrulamaya katılmaz.</item>
/// <item>Anahtar: RSA en az 2048, EC en az 256 bit. DSA, öteki anahtar türleri ve platformun okuyamadığı anahtar zayıftır.
/// Anahtar her sertifikada (kendinden imzalı dahil) denetlenir.</item>
/// </list>
/// Linux'ta OpenSSL'in güvenlik düzeyi zayıf algoritmalı zincirle el sıkışmayı düşürür; kural iki platformda aynıdır.
/// </remarks>
public static class CertificatePolicy
{
    internal const int MinRsaKeyBits = 2048;
    internal const int MinEcKeyBits = 256;

    private const string RsaKeyOid = "1.2.840.113549.1.1.1";
    private const string EcKeyOid = "1.2.840.10045.2.1";
    private const string RsaPssOid = "1.2.840.113549.1.1.10";

    /// <summary>Sertifika zayıf bir imza ya da anahtar taşıyorsa true.</summary>
    /// <exception cref="ArgumentNullException"><paramref name="certificate"/> null.</exception>
    public static bool IsWeak(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return HasWeakKey(certificate) || (!IsSelfSigned(certificate) && !HasAllowedSignature(certificate));
    }

    /// <summary>Yaprak ya da diğer sertifikalardan (ara sertifikalar, kök) biri zayıfsa true.</summary>
    /// <exception cref="ArgumentNullException"><paramref name="leaf"/>, <paramref name="others"/> ya da bir öğesi null.</exception>
    public static bool UsesWeakAlgorithm(X509Certificate2 leaf, IEnumerable<X509Certificate2> others)
    {
        ArgumentNullException.ThrowIfNull(leaf);
        ArgumentNullException.ThrowIfNull(others);
        if (IsWeak(leaf))
        {
            return true;
        }

        foreach (var certificate in others)
        {
            ArgumentNullException.ThrowIfNull(certificate, nameof(others));
            if (IsWeak(certificate))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Kendinden imzalı: Subject ve Issuer ham baytları eşit (K-031 (d)'nin güven çapası tanımı).</summary>
    internal static bool IsSelfSigned(X509Certificate2 certificate) =>
        certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData);

    private static bool HasWeakKey(X509Certificate2 certificate)
    {
        try
        {
            return certificate.PublicKey.Oid.Value switch
            {
                RsaKeyOid => IsBelow(certificate.GetRSAPublicKey(), MinRsaKeyBits),
                EcKeyOid => IsBelow(certificate.GetECDsaPublicKey(), MinEcKeyBits),
                _ => true,
            };
        }
        catch (Exception e) when (e is CryptographicException or PlatformNotSupportedException)
        {
            // Platformun okuyamadığı anahtar kabul edilmez. Desteklenmeyen eğri platforma göre CryptographicException ya
            // da PlatformNotSupportedException (OpenSSL) verir.
            return true;
        }
    }

    private static bool IsBelow(AsymmetricAlgorithm? key, int minimumBits)
    {
        using (key)
        {
            return key is null || key.KeySize < minimumBits;
        }
    }

    // İmza algoritması sertifikanın kendi DER'inden okunur (Certificate.signatureAlgorithm); PSS'in hash'i yalnız
    // parametrede yazılıdır. Okunamayan kodlama zayıf sayılır (fail-closed).
    private static bool HasAllowedSignature(X509Certificate2 certificate)
    {
        try
        {
            var outer = new AsnReader(certificate.RawDataMemory, AsnEncodingRules.DER).ReadSequence();
            outer.ReadEncodedValue(); // tbsCertificate
            var algorithm = outer.ReadSequence();
            return algorithm.ReadObjectIdentifier() switch
            {
                "1.2.840.113549.1.1.11" or "1.2.840.113549.1.1.12" or "1.2.840.113549.1.1.13" => true,
                "1.2.840.10045.4.3.2" or "1.2.840.10045.4.3.3" or "1.2.840.10045.4.3.4" => true,
                RsaPssOid => HasAllowedPssHash(algorithm),
                _ => false,
            };
        }
        catch (AsnContentException)
        {
            return false;
        }
    }

    // RSASSA-PSS-params ::= SEQUENCE { hashAlgorithm [0] EXPLICIT AlgorithmIdentifier DEFAULT sha1, ... } (RFC 4055).
    // Parametresiz ya da [0]'sız PSS'in hash'i SHA-1'dir.
    private static bool HasAllowedPssHash(AsnReader algorithm)
    {
        var hashTag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
        if (!algorithm.HasData)
        {
            return false;
        }

        var parameters = algorithm.ReadSequence();
        if (!parameters.HasData || !parameters.PeekTag().HasSameClassAndValue(hashTag))
        {
            return false;
        }

        return parameters.ReadSequence(hashTag).ReadSequence().ReadObjectIdentifier()
            is "2.16.840.1.101.3.4.2.1" or "2.16.840.1.101.3.4.2.2" or "2.16.840.1.101.3.4.2.3";
    }
}
