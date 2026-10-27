namespace AiConvertor.Storage;

/// <summary>
/// Depo sorgusu süre bütçesinde bitmediğinde fırlatılır (K-036 (g) 2026-10-17 eki; docs/depolama.md "audit"). Bugün
/// yalnız audit araması (<see cref="IConfigTransaction.QueryAuditAsync"/>) bütçelidir. İleti sabittir ve sorgu içeriği
/// taşımaz; kesilen deyimin hatası ya da bütçenin iptali iç istisnadadır. Çağıranın iptali bu istisna değil,
/// <see cref="OperationCanceledException"/>'dır.
/// </summary>
public sealed class StoreQueryTimeoutException : Exception
{
    private const string FixedMessage = "The audit query did not complete within its time budget.";

    /// <summary>İç istisnasız oluşturur.</summary>
    public StoreQueryTimeoutException()
        : base(FixedMessage)
    {
    }

    /// <summary>Kesilen deyimin hatası ya da bütçenin iptaliyle oluşturur.</summary>
    public StoreQueryTimeoutException(Exception? innerException)
        : base(FixedMessage, innerException)
    {
    }
}
