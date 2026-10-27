namespace AiConvertor.ControlPlane.Proxies;

/// <summary>
/// İçe aktarma ucunun eşzamanlılık tavanı (T-M9e-04 Karar 2; 4G-6; docs/yonetim-api.md "İçe aktarma"): en çok
/// <see cref="Capacity"/> içe aktarma kaynağını aynı anda çeker ve ayrıştırır. Bir içe aktarmanın tepe belleği düğüm
/// sınırıyla (<see cref="ProxyImporter.MaxNodes"/>) sınırlıdır; yuvalar eşzamanlı içe aktarmaların toplamını sınırlar.
/// Alma beklemesizdir; yuva yoksa uç 503 döner ve kaynak çekilmez. Semafor bu DI tekilinin örnek alanıdır, statik
/// değildir: aynı süreçteki iki kontrol düzlemi uygulaması yuvaları paylaşmaz (<c>TestRequestSlots</c> emsali). Üretimde
/// süreç başına bir kontrol düzlemi vardır; tavan böylece süreç başınadır.
/// </summary>
internal sealed class ImportSlots
{
    /// <summary>Yuva sayısı.</summary>
    internal const int Capacity = 2;

    private readonly SemaphoreSlim _slots = new(Capacity, Capacity);

    /// <summary>Boş yuva sayısı. Yalnız testler.</summary>
    internal int Available => _slots.CurrentCount;

    /// <summary>Boş bir yuva varsa onu alır; beklemez.</summary>
    /// <returns>Yuva alındıysa true; çağıran onu <see cref="Release"/> ile bırakır.</returns>
    public bool TryEnter() => _slots.Wait(0);

    /// <summary><see cref="TryEnter"/> ile alınan yuvayı bırakır.</summary>
    /// <exception cref="SemaphoreFullException">Alınmamış bir yuva bırakıldı.</exception>
    public void Release() => _slots.Release();
}
