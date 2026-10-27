namespace AiConvertor.ControlPlane.TestConsole;

/// <summary>
/// Test isteği ucunun eşzamanlılık tavanı (G-3; docs/yonetim-api.md "Test isteği"): en çok <see cref="Count"/> istek
/// aynı anda gönderilir. Kabul beklemesizdir; yuva yoksa uç 503 döner ve istek gönderilmez. Semafor bu DI tekilinin
/// örnek alanıdır, statik değildir: aynı süreçteki iki kontrol düzlemi uygulaması yuvaları paylaşmaz. Üretimde süreç
/// başına bir kontrol düzlemi vardır; tavan böylece süreç başınadır.
/// </summary>
internal sealed class TestRequestSlots
{
    /// <summary>Yuva sayısı.</summary>
    internal const int Count = 8;

    private readonly SemaphoreSlim _slots = new(Count, Count);

    /// <summary>Boş yuva sayısı. Yalnız testler.</summary>
    internal int Available => _slots.CurrentCount;

    /// <summary>Boş bir yuva varsa onu alır; beklemez.</summary>
    /// <returns>Yuva alındıysa true; çağıran onu <see cref="Release"/> ile bırakır.</returns>
    public bool TryEnter() => _slots.Wait(0);

    /// <summary><see cref="TryEnter"/> ile alınan yuvayı bırakır.</summary>
    /// <exception cref="SemaphoreFullException">Alınmamış bir yuva bırakıldı.</exception>
    public void Release() => _slots.Release();
}
