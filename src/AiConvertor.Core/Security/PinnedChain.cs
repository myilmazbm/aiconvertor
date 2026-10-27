using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AiConvertor.Core.Security;

/// <summary>
/// Sabitlenmiş köklere karşı, verilen anda zincir doğrulaması (K-023, MR-15). Sistem kökleri, sistem saati, iptal
/// denetimi ve ağdan sertifika indirme kullanılmaz. Geçerlilik aralığı platformun zaman denetimine bırakılmaz: zincirin
/// her sertifikası için uygulamada, UTC değerleriyle denetlenir (NotBefore dahil, NotAfter hariç). İstenen EKU hem
/// zincir politikasında hem yaprağın EKU uzantısında aranır: EKU uzantısı olmayan yaprak zincir politikasında "her
/// kullanım" sayıldığı için reddedilir. Kurulan zincirin yaprak ve kök dışındaki her öğesi çağıranın verdiği ara
/// sertifikalardan biri olmalıdır (SHA-256 eşitliği); platformun kendi depolarından gelen ara sertifika reddedilir.
/// </summary>
public static class PinnedChain
{
    /// <summary>
    /// Sunulan zincirden zincir kurmak için alınan en çok sertifika (5G-3). İç CA tek düzeylidir, meşru zincirde ara
    /// sertifika yoktur; sınır, karşı tarafın uzun bir listeyle zincir kurulumunu pahalılaştırmasını önler. Sınır yalnız
    /// karşı tarafın sunduğu zincire uygulanır; işletmecinin verdiği ara sertifikalar
    /// (<see cref="VerifyWithIntermediates"/>) sınırsızdır.
    /// </summary>
    internal const int MaxPresentedIntermediates = 4;

    /// <summary>
    /// <paramref name="leaf"/>, <paramref name="roots"/>'tan birine zincirlenir, <paramref name="now"/> anında
    /// geçerlidir, zincir <paramref name="requiredEku"/> için geçerlidir, yaprağın EKU uzantısı
    /// <paramref name="requiredEku"/>'yu açıkça içerir ve zincirin yaprak ve kök dışındaki her öğesi sunulan zincirden
    /// alınan sertifikalardandır. Bunların hepsi sağlanırsa true döner.
    /// </summary>
    /// <param name="leaf">Doğrulanacak sertifika.</param>
    /// <param name="roots">Güvenilen kökler. Güven yalnız bunlardan gelir; boş küme hiçbir sertifikayı doğrulamaz.</param>
    /// <param name="presented">
    /// Karşı tarafın sunduğu zincir (ör. TLS geri çağrısının zinciri). Yaprak dışı öğeleri ve ExtraStore'u yalnız zinciri
    /// kurmaya yarar; güven çapası olamaz. Bu sırayla en çok <see cref="MaxPresentedIntermediates"/> sertifika alınır,
    /// fazlası yok sayılır; kurulan zincirin ara öğeleri alınanlardan olmalıdır.
    /// </param>
    /// <param name="now">
    /// Geçerlilik aralığının denetlendiği an (TimeProvider saati). Zincirin her sertifikası için NotBefore ≤ now &lt; NotAfter
    /// olmalıdır. Karşılaştırma UTC değerleriyle uygulamada yapılır (<see cref="IsWithinValidity"/>); platformun saat
    /// dilimine bağlı zaman denetimi kullanılmaz.
    /// </param>
    /// <param name="requiredEku">İstenen EKU OID'i (ör. <see cref="CertificateUsages.ServerAuthOid"/>).</param>
    /// <remarks>
    /// Uzantılar zincir kurulduktan sonra çözülür; yani yalnız sabitlenmiş bir kökün imzaladığı sertifikada. Zincir kurulumu
    /// ya da bozuk kodlanmış bir uzantı <see cref="CryptographicException"/> fırlatırsa sonuç false olur (fail-closed).
    /// Linux/OpenSSL 3'te AKID/SKI uyuşmazlığında (yaprağın AKID'i, aynı adlı sabitlenmiş kökün SKI'sını göstermez)
    /// <see cref="X509Chain.Build"/> false döndürmek yerine <see cref="CryptographicException"/> fırlatır; bu da false olur.
    /// </remarks>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="leaf"/>, <paramref name="roots"/> ya da <paramref name="requiredEku"/> null.
    /// </exception>
    public static bool Verify(
        X509Certificate2 leaf, IReadOnlyCollection<X509Certificate2> roots, X509Chain? presented,
        DateTimeOffset now, string requiredEku)
    {
        ArgumentNullException.ThrowIfNull(leaf);
        ArgumentNullException.ThrowIfNull(roots);
        ArgumentNullException.ThrowIfNull(requiredEku);
        var given = new X509Certificate2Collection();
        AddPresentedIntermediates(given, presented);
        return VerifyCore(leaf, roots, given, now, requiredEku, out _);
    }

    /// <summary>
    /// <see cref="Verify"/> gibidir; zinciri kurmaya yarayan sertifikalar karşı tarafın zinciri yerine çağıranın listesinden
    /// gelir (ör. <c>mtls</c> politikasının truststore'undaki ara sertifikalar, K-031 (d)) ve listenin hepsi kullanılır.
    /// </summary>
    /// <param name="leaf">Doğrulanacak sertifika.</param>
    /// <param name="roots">Güvenilen kökler. Güven yalnız bunlardan gelir; boş küme hiçbir sertifikayı doğrulamaz.</param>
    /// <param name="intermediates">
    /// Zinciri kurmaya yarayan sertifikaların tamamı (truststore'da en çok 32); yalnız ExtraStore'a girer, listede bir kök
    /// olsa da güven çapası olamaz. Kurulan zincirin yaprak ve kök dışındaki her öğesi bu listede olmalıdır (RFC 5280
    /// §6.1.3 (a)(2): sırası ve sayısı zincir kurulumunu kısıtlamaz).
    /// </param>
    /// <param name="now">Geçerlilik aralığının denetlendiği an; kural sunulan zincirli biçimdekiyle aynıdır.</param>
    /// <param name="requiredEku">İstenen EKU OID'i (ör. <see cref="CertificateUsages.ClientAuthOid"/>).</param>
    /// <param name="validUntil">
    /// Başarıda kurulan zincirin öğelerinin en erken NotAfter'ı (UTC; o an geçersizdir); başarısızlıkta
    /// <see cref="DateTimeOffset.MinValue"/>. Sonucu saklayan çağıran onu bu ana dek kullanır.
    /// </param>
    /// <exception cref="ArgumentNullException">
    /// <paramref name="leaf"/>, <paramref name="roots"/>, <paramref name="intermediates"/> ya da
    /// <paramref name="requiredEku"/> null.
    /// </exception>
    /// <exception cref="ArgumentException"><paramref name="intermediates"/>'in bir öğesi null.</exception>
    public static bool VerifyWithIntermediates(
        X509Certificate2 leaf, IReadOnlyCollection<X509Certificate2> roots,
        IReadOnlyCollection<X509Certificate2> intermediates, DateTimeOffset now, string requiredEku,
        out DateTimeOffset validUntil)
    {
        ArgumentNullException.ThrowIfNull(leaf);
        ArgumentNullException.ThrowIfNull(roots);
        ArgumentNullException.ThrowIfNull(intermediates);
        ArgumentNullException.ThrowIfNull(requiredEku);
        var given = new X509Certificate2Collection();
        foreach (var certificate in intermediates)
        {
            given.Add(certificate ?? throw new ArgumentException(
                "Intermediate certificates must not be null.", nameof(intermediates)));
        }

        return VerifyCore(leaf, roots, given, now, requiredEku, out validUntil);
    }

    // İki biçimin ortak gövdesi; yalnız verilen kümenin kaynağı ayrışır.
    private static bool VerifyCore(
        X509Certificate2 leaf, IReadOnlyCollection<X509Certificate2> roots, X509Certificate2Collection given,
        DateTimeOffset now, string requiredEku, out DateTimeOffset validUntil)
    {
        validUntil = DateTimeOffset.MinValue;
        if (roots.Count == 0)
        {
            return false;
        }

        using var chain = new X509Chain();
        try
        {
            var policy = chain.ChainPolicy;
            policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            foreach (var root in roots)
            {
                policy.CustomTrustStore.Add(root);
            }

            policy.ExtraStore.AddRange(given);
            policy.RevocationMode = X509RevocationMode.NoCheck;
            // Eksik issuer yapraktaki AIA adresinden indirilmez: indirme Outbound Guard'dan geçmez, adresi karşı taraf seçer
            // ve TLS geri çağrısını bloklar. Sabitlenmiş kökler ve verilen ara sertifikalar zinciri kurmaya yeter.
            policy.DisableCertificateDownloads = true;
            policy.VerificationTime = now.UtcDateTime;
            policy.VerificationTimeIgnored = false;
            // Zaman denetimi platforma bırakılmaz: Linux'ta VerificationTime OpenSSL'e yerel saat olarak geçer ve glibc'nin
            // saat dilimiyle çevrilir; o dilim .NET'inkinden ayrışınca an kayar. Karar UTC değerleriyle IsWithinValidity'dedir.
            policy.VerificationFlags =
                X509VerificationFlags.IgnoreNotTimeValid | X509VerificationFlags.IgnoreNotTimeNested;
            policy.ApplicationPolicy.Add(new Oid(requiredEku));

            if (!chain.Build(leaf) || !IsWithinValidity(chain, now) || !AreIntermediatesGiven(chain.ChainElements, given))
            {
                return false;
            }

            // EKU uzantısı olmayan yaprak zincir politikasında "her kullanım" sayılır; istenen EKU uzantıda açıkça aranır.
            if (!HasExtendedKeyUsage(leaf, requiredEku))
            {
                return false;
            }

            validUntil = EarliestNotAfter(chain);
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
        finally
        {
            // Zincir öğelerinin sertifikaları Build'in ürettiği yeni örneklerdir; verilen kümeninkiler değil.
            foreach (var element in chain.ChainElements)
            {
                element.Certificate.Dispose();
            }
        }
    }

    /// <summary>
    /// Sertifikanın EKU uzantısı <paramref name="oid"/>'i içeriyorsa true; uzantı yoksa ya da OID'lerden hiçbiri ordinal
    /// olarak eşit değilse false.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="certificate"/> ya da <paramref name="oid"/> null.</exception>
    /// <exception cref="CryptographicException">EKU uzantısı bozuk kodlanmış.</exception>
    public static bool HasExtendedKeyUsage(X509Certificate2 certificate, string oid)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(oid);

        foreach (var extension in certificate.Extensions)
        {
            if (extension is X509EnhancedKeyUsageExtension usage)
            {
                foreach (var candidate in usage.EnhancedKeyUsages)
                {
                    if (string.Equals(candidate.Value, oid, StringComparison.Ordinal))
                    {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /// <summary>
    /// Kurulan zincirin her öğesi için <c>NotBefore ≤ now &lt; NotAfter</c> ise true. Karşılaştırma UTC'dedir:
    /// <see cref="X509Certificate2"/>'nin yerel saate çevirdiği değer aynı .NET saat dilimiyle geri çevrilir.
    /// </summary>
    /// <remarks>
    /// Platformlar NotAfter anının kendisinde de ayrışır (Windows o anı geçerli sayar, OpenSSL saymaz); kural burada
    /// tektir: NotBefore dahil, NotAfter hariç.
    /// </remarks>
    internal static bool IsWithinValidity(X509Chain chain, DateTimeOffset now)
    {
        var utcNow = now.UtcDateTime;
        foreach (var element in chain.ChainElements)
        {
            var certificate = element.Certificate;
            if (utcNow < certificate.NotBefore.ToUniversalTime() || utcNow >= certificate.NotAfter.ToUniversalTime())
            {
                return false;
            }
        }

        return true;
    }

    // Yaprak ve kök dışındaki her öğe verilen kümede olmalıdır (6bG2-2). Windows'ta CustomRootTrust kipi de platform CA
    // depolarındaki (CurrentUser\CA) ara sertifikaları kullanır; iki platformda da kök kümesindeki kendinden imzalı olmayan
    // bir sertifika ara öğe olur. Güven çapası değişmez; "yalnız verilen ara sertifikalar" kuralı bu denetimle her
    // platformda tutar. Eşitlik DER'in SHA-256'sıyladır: öğeler Build'in ürettiği yeni örneklerdir.
    private static bool AreIntermediatesGiven(X509ChainElementCollection elements, X509Certificate2Collection given)
    {
        if (elements.Count <= 2)
        {
            return true;
        }

        const int Size = SHA256.HashSizeInBytes;
        var digests = new byte[given.Count * Size];
        for (var i = 0; i < given.Count; i++)
        {
            SHA256.HashData(given[i].RawDataMemory.Span, digests.AsSpan(i * Size, Size));
        }

        Span<byte> digest = stackalloc byte[Size];
        for (var e = 1; e < elements.Count - 1; e++)
        {
            SHA256.HashData(elements[e].Certificate.RawDataMemory.Span, digest);
            var found = false;
            for (var offset = 0; offset < digests.Length && !found; offset += Size)
            {
                found = digests.AsSpan(offset, Size).SequenceEqual(digest);
            }

            if (!found)
            {
                return false;
            }
        }

        return true;
    }

    // Zincirin geçerli kalacağı son an: öğelerin en erken NotAfter'ı (6bG-3). Ara sertifika ya da kök yapraktan önce
    // biterse sonuç onunla biter.
    private static DateTimeOffset EarliestNotAfter(X509Chain chain)
    {
        var earliest = DateTime.MaxValue;
        foreach (var element in chain.ChainElements)
        {
            var notAfter = element.Certificate.NotAfter.ToUniversalTime();
            if (notAfter < earliest)
            {
                earliest = notAfter;
            }
        }

        return new DateTimeOffset(DateTime.SpecifyKind(earliest, DateTimeKind.Utc));
    }

    // Sunulan zincirin yaprak dışı öğeleri ve karşı tarafın gönderdiği sertifikalar (SslStream bunları sunulan zincirin
    // ExtraStore'una koyar; platform zinciri yaprakta kesmişse öğe listesi onları taşımaz). Buradan gelen hiçbir sertifika
    // güven çapası olamaz; güven yalnız CustomTrustStore'dandır. Önce öğeler, sonra ExtraStore alınır; sınır ikisinin
    // toplamına uygulanır.
    private static void AddPresentedIntermediates(X509Certificate2Collection given, X509Chain? presented)
    {
        if (presented is null)
        {
            return;
        }

        var elements = presented.ChainElements;
        for (var i = 1; i < elements.Count && given.Count < MaxPresentedIntermediates; i++)
        {
            given.Add(elements[i].Certificate);
        }

        foreach (var certificate in presented.ChainPolicy.ExtraStore)
        {
            if (given.Count >= MaxPresentedIntermediates)
            {
                break;
            }

            given.Add(certificate);
        }
    }
}
