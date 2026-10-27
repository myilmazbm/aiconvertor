using System.Security.Cryptography.X509Certificates;

namespace AiConvertor.Core.Security;

/// <summary>Sertifika süre dolumu aşaması (K-031 (g)): uyarılar aşama başına bir kez yazılır.</summary>
public enum CertificateExpiryStage
{
    /// <summary>Kalan süre 30 günden uzun.</summary>
    None,

    /// <summary>Kalan süre en çok 30 gün.</summary>
    Days30,

    /// <summary>Kalan süre en çok 14 gün.</summary>
    Days14,

    /// <summary>Kalan süre en çok 7 gün.</summary>
    Days7,

    /// <summary>Süre doldu (kalan süre sıfır ya da negatif).</summary>
    Expired,
}

/// <summary>Süre dolumu hesapları; zaman çağıranın saatinden (<see cref="TimeProvider"/>) gelir.</summary>
public static class CertificateExpiry
{
    private static readonly TimeSpan SevenDays = TimeSpan.FromDays(7);
    private static readonly TimeSpan FourteenDays = TimeSpan.FromDays(14);
    private static readonly TimeSpan ThirtyDays = TimeSpan.FromDays(30);

    /// <summary>
    /// Aşama: kalan ≤ 0 → <see cref="CertificateExpiryStage.Expired"/>; ≤ 7 gün → <see cref="CertificateExpiryStage.Days7"/>;
    /// ≤ 14 gün → <see cref="CertificateExpiryStage.Days14"/>; ≤ 30 gün → <see cref="CertificateExpiryStage.Days30"/>;
    /// aksi hâlde <see cref="CertificateExpiryStage.None"/>.
    /// </summary>
    public static CertificateExpiryStage Stage(DateTimeOffset notAfter, DateTimeOffset now)
    {
        var remaining = notAfter - now;
        if (remaining <= TimeSpan.Zero)
        {
            return CertificateExpiryStage.Expired;
        }

        if (remaining <= SevenDays)
        {
            return CertificateExpiryStage.Days7;
        }

        if (remaining <= FourteenDays)
        {
            return CertificateExpiryStage.Days14;
        }

        return remaining <= ThirtyDays ? CertificateExpiryStage.Days30 : CertificateExpiryStage.None;
    }

    /// <summary>
    /// Kalan tam gün: kalan süre pozitifse yukarı (29 g 23 sa → 30), değilse aşağı (−1,5 g → −2) yuvarlanır; tam bitişte 0.
    /// </summary>
    public static int RemainingDays(DateTimeOffset notAfter, DateTimeOffset now)
    {
        var days = (notAfter - now).TotalDays;
        return (int)(days > 0 ? Math.Ceiling(days) : Math.Floor(days));
    }

    /// <summary>Sertifikanın bitişi, UTC (<see cref="X509Certificate2.NotAfter"/> yerel saattir).</summary>
    /// <exception cref="ArgumentNullException"><paramref name="certificate"/> null.</exception>
    public static DateTimeOffset NotAfterUtc(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero);
    }

    /// <summary>
    /// Sertifikaların (ör. bir keystore zinciri: yaprak ve ara sertifikalar) en erken bitişi, UTC (K-031 (g) notu).
    /// Karşılaştırma <see cref="NotAfterUtc"/> değerleriyle yapılır.
    /// </summary>
    /// <param name="der">DER kodlu sertifikalar.</param>
    /// <exception cref="ArgumentNullException"><paramref name="der"/> null.</exception>
    /// <exception cref="ArgumentException"><paramref name="der"/> boş.</exception>
    /// <exception cref="System.Security.Cryptography.CryptographicException">Bir öğe sertifika olarak açılamıyor.</exception>
    public static DateTimeOffset EarliestNotAfter(IEnumerable<ReadOnlyMemory<byte>> der)
    {
        ArgumentNullException.ThrowIfNull(der);
        DateTimeOffset? earliest = null;
        foreach (var certificate in der)
        {
            using var loaded = X509CertificateLoader.LoadCertificate(certificate.Span);
            var notAfter = NotAfterUtc(loaded);
            if (earliest is null || notAfter < earliest.Value)
            {
                earliest = notAfter;
            }
        }

        return earliest ?? throw new ArgumentException("At least one certificate is required.", nameof(der));
    }
}
