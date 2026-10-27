namespace AiConvertor.Gateway.Snapshots;

/// <summary>
/// Snapshot takasından sonra çağrılan gözlemci. Takası atlatan çalışma durumu (hedef durumu, proxy düzeyi durum,
/// istemci önbelleği) etkin snapshot'ın nesneleriyle burada uzlaştırılır; eskiyen durum temizlenir.
/// </summary>
internal interface ISnapshotObserver
{
    /// <summary>
    /// <see cref="SnapshotHolder.Swap"/> referans değişiminden sonra, senkron ve takas sırasıyla çağırır; çağrı anında
    /// <paramref name="current"/> etkin snapshot'tır. İstisna takası geri almaz ve sonraki gözlemcileri durdurmaz.
    /// </summary>
    void OnSwapped(CompiledSnapshot current);
}
