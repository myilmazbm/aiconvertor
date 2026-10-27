using AiConvertor.Agent.Channel;

namespace AiConvertor.Agent.Sync;

/// <summary>
/// Senkron döngüsünün beklemeleri (docs/senkron-protokolu.md "Ajan: senkron döngüsü", "Ajan: kimlik kümesi"): taşıma
/// hatasından sonra geri çekilme (1 sn'den başlar, ikiye katlanır, 30 sn tavanlı, ±%20 sapma), kimlik kümesi çekme
/// hatasından sonra yeniden deneme (1 dk'dan başlar, ikiye katlanır, 15 dk tavanlı, ±%20 sapma; FR-10.11), normal akış
/// sonunda 0–1 sn'lik yeniden bağlanma gecikmesi ve TimeProvider'lı bekleme.
/// </summary>
internal static class Backoff
{
    internal static readonly TimeSpan Initial = TimeSpan.FromSeconds(1);
    internal static readonly TimeSpan Max = TimeSpan.FromSeconds(30);

    /// <summary>Kimlik kümesi çekme hatasından sonraki ilk yeniden denemenin tabanı.</summary>
    internal static readonly TimeSpan IdentityRetryInitial = TimeSpan.FromMinutes(1);

    /// <summary>Kimlik kümesi yeniden denemesinin taban tavanı.</summary>
    internal static readonly TimeSpan IdentityRetryMax = TimeSpan.FromMinutes(15);

    /// <summary>Normal akış sonundan sonra yeniden bağlanmadan önceki en uzun rastgele gecikme.</summary>
    internal static readonly TimeSpan MaxReconnectDelay = TimeSpan.FromSeconds(1);

    /// <summary>Sapma oranı: gecikme taban değerin %80'i ile %120'si arasındadır.</summary>
    internal const double Jitter = 0.2;

    /// <summary>Art arda <paramref name="failures"/>. hatadan sonraki gecikme; sapma <see cref="Random.Shared"/>'dandır.</summary>
    internal static TimeSpan Delay(int failures) => Delay(failures, Random.Shared.NextDouble());

    /// <summary>
    /// Art arda <paramref name="failures"/>. hatadan sonraki gecikme. Taban 1, 2, 4, … sn'dir ve 30 sn'de durur; sapma
    /// tavandan sonra uygulanır. <paramref name="sample"/> [0, 1) aralığındadır; 0 tabanın %80'ini, 1'e yaklaşan değer
    /// %120'sini verir.
    /// </summary>
    internal static TimeSpan Delay(int failures, double sample) => Jittered(failures, Initial, Max, sample);

    /// <summary>
    /// Art arda <paramref name="failures"/>. kimlik kümesi çekme hatasından sonraki yeniden deneme gecikmesi; sapma
    /// <see cref="Random.Shared"/>'dandır.
    /// </summary>
    internal static TimeSpan IdentityRetryDelay(int failures) => IdentityRetryDelay(failures, Random.Shared.NextDouble());

    /// <summary>
    /// Art arda <paramref name="failures"/>. kimlik kümesi çekme hatasından sonraki gecikme. Taban 60, 120, 240, 480 sn'dir
    /// ve 900 sn'de durur; sapma ve <paramref name="sample"/> <see cref="Delay(int, double)"/>'dakiyle aynıdır.
    /// </summary>
    internal static TimeSpan IdentityRetryDelay(int failures, double sample) =>
        Jittered(failures, IdentityRetryInitial, IdentityRetryMax, sample);

    /// <summary>Normal akış sonundan sonraki gecikme: 0 ile 1 sn arasında rastgele.</summary>
    internal static TimeSpan ReconnectDelay() => ReconnectDelay(Random.Shared.NextDouble());

    /// <summary><paramref name="sample"/> [0, 1) aralığındadır.</summary>
    internal static TimeSpan ReconnectDelay(double sample)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(sample);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(sample, 1.0);
        return MaxReconnectDelay * sample;
    }

    /// <summary>
    /// <paramref name="delay"/> kadar ya da <paramref name="wake"/> tamamlanana dek bekler. Bekleme bir
    /// <see cref="CancellationTokenSource"/> zamanlayıcısıyla kurulur (istek süreleri gibi); <c>Task.Delay</c>'in
    /// zamanlayıcısı kayıt ve yenileme beklemelerine ayrılmıştır, böylece testlerin saati yenileme dizisini senkron
    /// beklemelerinden ayırabilir.
    /// </summary>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal static async Task WaitAsync(
        TimeSpan delay, TimeProvider timeProvider, CancellationToken cancellationToken, Task? wake = null)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var timer = new CancellationTokenSource(delay, timeProvider);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timer.Token);
        var elapsed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using (linked.Token.UnsafeRegister(static state => ((TaskCompletionSource)state!).TrySetResult(), elapsed))
        {
            await (wake is null ? elapsed.Task : Task.WhenAny(elapsed.Task, wake)).ConfigureAwait(false);
        }

        cancellationToken.ThrowIfCancellationRequested();
    }

    private static TimeSpan Jittered(int failures, TimeSpan initial, TimeSpan max, double sample)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(sample);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(sample, 1.0);
        var baseDelay = ControlPlaneChannel.Backoff(failures, initial, max);
        return baseDelay * (1 - Jitter + (2 * Jitter * sample));
    }
}
