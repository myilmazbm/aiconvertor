using System.ComponentModel;
using AiConvertor.Gateway.Snapshots;

namespace AiConvertor.Gateway.Testing;

/// <summary>
/// Bağımsız gateway'in yerel kimlik kümesi kaynağının test kancası (T-M6c-DZ-03 (1); mimari §5 "Test kancaları"): Host
/// testleri kaynağın denemelerini yansımasız gözler ve sıralar. Yalnız testler DI'a kaydeder; ürün onu kaydetmez. Kayıt
/// varsa kaynak kurulurken kancaya bağlanır; kayıt yoksa kaynağın davranışı değişmez.
/// </summary>
[EditorBrowsable(EditorBrowsableState.Never)]
public sealed class IdentitySetSourceTestHook
{
    private FileIdentitySetSource? _source;

    /// <summary>Tamamlanan yükleme denemelerinin sayısı; iptal edilen denemeler sayılmaz. Bağlanmamış kancada 0'dır.</summary>
    public long AttemptCount => Volatile.Read(ref _source)?.AttemptCount ?? 0;

    /// <summary>
    /// <see cref="AttemptCount"/> en az <paramref name="count"/> olunca tamamlanır. İptalde
    /// <see cref="OperationCanceledException"/> fırlatır.
    /// </summary>
    /// <exception cref="InvalidOperationException">Kanca bir kaynağa bağlanmadı.</exception>
    public Task WaitForAttemptCountAsync(long count, CancellationToken cancellationToken) =>
        Source.WaitForAttemptCountAsync(count, cancellationToken);

    /// <summary>
    /// Denemeleri sıralayan kilidi alır: dönen nesne dispose edilene dek hiçbir deneme dosyayı okumaz ve süren deneme
    /// yoktur. İkinci dispose kilidi ikinci kez bırakmaz. İptalde <see cref="OperationCanceledException"/> fırlatır.
    /// </summary>
    /// <exception cref="InvalidOperationException">Kanca bir kaynağa bağlanmadı.</exception>
    public Task<IDisposable> HoldAsync(CancellationToken cancellationToken) => Source.HoldAsync(cancellationToken);

    private const string AlreadyAttachedMessage = "The identity set source is already attached.";

    private FileIdentitySetSource Source => Volatile.Read(ref _source)
        ?? throw new InvalidOperationException("The identity set source is not attached.");

    /// <summary>
    /// Kanca bir kaynağa bağlıysa fırlatır. Kaynağın kurucusu zamanlayıcıyı kurmadan önce çağırır: ikinci kaynağın
    /// kurulumu zamanlayıcı bırakmadan düşer (T-M9-01 (3)). Bağlamanın kendisi <see cref="Attach"/>'tedir.
    /// </summary>
    /// <exception cref="InvalidOperationException">Kanca zaten bağlı.</exception>
    internal void EnsureNotAttached()
    {
        if (Volatile.Read(ref _source) is not null)
        {
            throw new InvalidOperationException(AlreadyAttachedMessage);
        }
    }

    /// <summary>Kancayı kaynağa bağlar; kaynağın kurucusu çağırır. Kanca yalnız bir kaynağa bağlanır.</summary>
    /// <exception cref="InvalidOperationException">Kanca zaten bağlı.</exception>
    internal void Attach(FileIdentitySetSource source)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (Interlocked.CompareExchange(ref _source, source, null) is not null)
        {
            throw new InvalidOperationException(AlreadyAttachedMessage);
        }
    }
}
