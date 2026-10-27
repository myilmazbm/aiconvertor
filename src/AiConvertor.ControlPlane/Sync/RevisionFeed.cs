using System.Collections.Concurrent;

namespace AiConvertor.ControlPlane.Sync;

/// <summary>
/// Ortam başına değişim sinyali: ortamın etkin revizyonu, kimlik nesli ya da izleme oturumu (<c>tracing_id</c>) değişti
/// (docs/senkron-protokolu.md "Olay akışı, uzun yoklama, snapshot ve rapor" ve "İzleme komutu"; docs/kimlik.md "Kimlik
/// nesli"). Değer tutmaz: doğru kaynak depodur, sinyal yalnız bekleyen akışları ve yoklamaları erken uyandırır. Kullanım
/// kuralı: sinyal görevi etkin revizyon, nesil ve izleme belirteci okunmadan <b>önce</b> alınır; okumayla sinyal arasında
/// gelen değişiklik görevi tamamlar ve kaçırılmaz.
/// </summary>
internal sealed class RevisionFeed
{
    // Tamamlanan kaynak sözlükten çıkarılır; bekleyen yoksa ortamın kaydı da yoktur.
    private readonly ConcurrentDictionary<string, TaskCompletionSource> _sources = new(StringComparer.Ordinal);

    /// <summary>Ortamın bir sonraki <see cref="Signal"/>'inde tamamlanan görevi döndürür.</summary>
    public Task GetChangeTask(string environment)
    {
        ArgumentException.ThrowIfNullOrEmpty(environment);

        // Devamlar Signal'i çağıranın iş parçacığında (dağıtımın isteğinde) çalışmasın.
        return _sources.GetOrAdd(environment,
            static _ => new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)).Task;
    }

    /// <summary>
    /// Ortamın bekleyen görevini tamamlar; sonraki <see cref="GetChangeTask"/> yeni bir görev alır. Bekleyen yoksa
    /// etkisizdir.
    /// </summary>
    public void Signal(string environment)
    {
        ArgumentException.ThrowIfNullOrEmpty(environment);
        if (_sources.TryRemove(environment, out var source))
        {
            source.TrySetResult();
        }
    }
}
