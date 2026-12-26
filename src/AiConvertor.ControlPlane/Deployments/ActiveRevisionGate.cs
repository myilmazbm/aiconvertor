namespace AiConvertor.ControlPlane.Deployment;

/// <summary>
/// Revizyonu istek başına çözen dört <c>/v1</c> ucunun ortak tek yuvası (docs/yonetim-api.md): <c>route-conflicts</c>
/// (T-M10-DZ-02; 10G-1), OpenAPI (T-M10-DZ-05; 10G2-2), sertifika listesi ve revizyon dışa aktarımı (T-M11b-15; 10M3-6).
/// Her uç revizyonu çözer ve yanıtını bellekte kurar; tek yuva dört ucun toplam belleğini sınırlar ve eşzamanlı
/// isteklerin onu çoğaltmasını önler. Alma beklemelidir: uç 503 dönmez ve bekleyen istek içerik tutmaz. Semafor bu DI
/// tekilinin örnek alanıdır, statik değildir: aynı süreçteki iki kontrol düzlemi uygulaması yuvayı paylaşmaz
/// (<c>ImportSlots</c> emsali).
/// </summary>
internal sealed class ActiveRevisionGate
{
    private readonly SemaphoreSlim _slot = new(1, 1);
    private int _waiting;

    /// <summary>Yuva bekleyen istek sayısı; yuva sahibi sayılmaz. Yalnız testler.</summary>
    internal int Waiting => Volatile.Read(ref _waiting);

    /// <summary>Yuvayı alır; doluysa boşalana dek bekler. Çağıran yuvayı <see cref="Release"/> ile bırakır.</summary>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> iptal edildi; yuva alınmadı.</exception>
    public Task EnterAsync(CancellationToken ct)
    {
        var entered = _slot.WaitAsync(ct);
        return entered.IsCompleted ? entered : CountWaitAsync(entered);
    }

    /// <summary><see cref="EnterAsync"/> ile alınan yuvayı bırakır.</summary>
    /// <exception cref="SemaphoreFullException">Alınmamış bir yuva bırakıldı.</exception>
    public void Release() => _slot.Release();

    // İstek kuyruğa girdikten sonra sayılır: sayaçta görünen istek gerçekten yuva bekliyordur.
    private async Task CountWaitAsync(Task entered)
    {
        Interlocked.Increment(ref _waiting);
        try
        {
            await entered;
        }
        finally
        {
            Interlocked.Decrement(ref _waiting);
        }
    }
}
