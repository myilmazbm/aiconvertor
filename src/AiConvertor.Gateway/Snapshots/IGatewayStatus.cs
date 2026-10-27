namespace AiConvertor.Gateway.Snapshots;

/// <summary>
/// Gateway'in yapılandırma durumu: etkin revizyon ve yükleme denemelerinin sonucu. Readiness (MR-5) ve testler
/// yükleme sonuçlarını zamanlamaya bağlı olmadan bununla gözler.
/// </summary>
public interface IGatewayStatus
{
    /// <summary>Etkin snapshot'ın revizyonu; henüz geçerli bir snapshot uygulanmadıysa null.</summary>
    long? CurrentRevision { get; }

    /// <summary>Tamamlanan yükleme denemelerinin sayısı; sonuç ne olursa olsun her denemede 1 artar.</summary>
    long ReloadCount { get; }

    /// <summary>
    /// Son reddedilen yüklemenin ilk hata kodu. Başarılı yüklemede null olur; değişmeyen içerik ve eksik dosya onu
    /// değiştirmez.
    /// </summary>
    string? LastRejectedCode { get; }

    /// <summary>
    /// <see cref="CurrentRevision"/> <paramref name="revision"/> olunca tamamlanır; zaten öyleyse hemen tamamlanır.
    /// İptalde <see cref="OperationCanceledException"/> fırlatır.
    /// </summary>
    Task WaitForRevisionAsync(long revision, CancellationToken cancellationToken);

    /// <summary>
    /// <see cref="ReloadCount"/> en az <paramref name="count"/> olunca tamamlanır. İptalde
    /// <see cref="OperationCanceledException"/> fırlatır.
    /// </summary>
    Task WaitForReloadCountAsync(long count, CancellationToken cancellationToken);
}
