namespace AiConvertor.Storage;

/// <summary>İşlemin erişim türü (docs/depolama.md "İşlem modeli").</summary>
public enum StoreAccess
{
    /// <summary>Okuma işlemi: tutarlı bir anlık görüntü görür, yazmayı beklemez; yazma metotları reddedilir.</summary>
    Read,

    /// <summary>Yazma işlemi: yazma işlemleri birbirini dışlar (tek yazıcı).</summary>
    Write,
}

/// <summary>
/// Yapılandırma deposu sağlayıcısı (K-003, docs/mimari.md §6). Nesneler JSON belge olarak, iyimser eşzamanlılıkla ve
/// işlem içinde saklanır. Sözleşme <see cref="IConfigTransaction"/> belgesinde ve docs/depolama.md'dedir; her sağlayıcı
/// aynı uygunluk setini geçer.
/// </summary>
public interface IConfigStore : IAsyncDisposable
{
    /// <summary>
    /// Veritabanını gerekirse oluşturur ve bekleyen şema göçlerini sırayla uygular. Tekrar çağrı etkisizdir. Veritabanı
    /// bu binary'nin bildiğinden yeni bir şema sürümündeyse <see cref="StoreSchemaException"/> fırlatır.
    /// </summary>
    Task InitializeAsync(CancellationToken ct);

    /// <summary>
    /// Yeni bir işlem açar. <see cref="StoreAccess.Write"/> başka bir yazma işlemi sürerken onun bitmesini bekler.
    /// Depo dispose edildikten sonra <see cref="ObjectDisposedException"/> fırlatır.
    /// </summary>
    Task<IConfigTransaction> BeginAsync(StoreAccess access, CancellationToken ct);
}
