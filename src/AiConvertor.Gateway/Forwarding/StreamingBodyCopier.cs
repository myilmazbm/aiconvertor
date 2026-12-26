using System.Buffers;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>Akış kopyasının bitiş nedeni.</summary>
internal enum StreamingCopyResult
{
    /// <summary>Upstream gövdesi sonuna dek istemciye yazıldı.</summary>
    Completed,

    /// <summary>Hareketsizlik sınırı doldu; hedef suçlanmaz.</summary>
    IdleTimeout,

    /// <summary>Upstream gövdesi okunamadı.</summary>
    UpstreamFailure,

    /// <summary>İstemci gitti ya da yanıt ona yazılamadı.</summary>
    ClientAborted,
}

/// <param name="Result">Bitiş nedeni.</param>
/// <param name="Exception">Kopyayı bitiren istisna; <see cref="StreamingCopyResult.Completed"/>'da null.</param>
internal readonly record struct StreamingCopyOutcome(StreamingCopyResult Result, Exception? Exception);

/// <summary>
/// SSE gövdesini kendi hareketsizlik sınırıyla kopyalar (K-042 (j)). İlk okumadan önce başlıkları istemciye gönderir; her
/// okumayı hemen yazar ve boşaltır. Her okuma ve yazma sınırı sıfırlar. YARP'ın etkinlik belirtecini (rotanın
/// <c>timeout_seconds</c>'ı) kullanmaz.
/// <para>
/// İstisna fırlatmaz: YARP dönüştürücü istisnasında <c>Response.Clear()</c> çağırır ve başlamış yanıtta bu ikinci bir
/// hatadır. Bağlantıyı da kesmez: kesme <see cref="HttpContext.RequestAborted"/>'ı iptal eder ve hedefin sonucunu istemci
/// iptaline çevirirdi; middleware sonuç işlendikten sonra keser.
/// </para>
/// </summary>
internal static class StreamingBodyCopier
{
    private const int BufferBytes = 16_384;

    public static async ValueTask<StreamingCopyOutcome> CopyAsync(HttpContext httpContext, HttpContent source,
        TimeSpan idleTimeout, TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(timeProvider);
        var response = httpContext.Response;
        var aborted = httpContext.RequestAborted;

        // İki kaynak ayrıdır: sınırın dolması istemci iptalinden ayırt edilir.
        using var idle = new CancellationTokenSource(idleTimeout, timeProvider);
        using var either = CancellationTokenSource.CreateLinkedTokenSource(idle.Token, aborted);
        var token = either.Token;
        byte[]? buffer = null;
        try
        {
            try
            {
                await response.StartAsync(token).ConfigureAwait(false);
                await response.Body.FlushAsync(token).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                return WriteFailed(ex, idle.Token);
            }

            Stream? body = null;
            while (true)
            {
                int read;
                try
                {
                    // Akış YARP'ındır; yanıtla birlikte bırakılır. Boştaki akış tampon tutmaz: veri sıfır baytlık
                    // okumayla beklenir.
                    body ??= await source.ReadAsStreamAsync(token).ConfigureAwait(false);
                    await body.ReadAsync(Memory<byte>.Empty, token).ConfigureAwait(false);
                    buffer = ArrayPool<byte>.Shared.Rent(BufferBytes);
                    read = await body.ReadAsync(buffer, token).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    return ReadFailed(ex, idle.Token, aborted);
                }

                if (read == 0)
                {
                    return new StreamingCopyOutcome(StreamingCopyResult.Completed, null);
                }

                idle.CancelAfter(idleTimeout);
                try
                {
                    await response.Body.WriteAsync(buffer.AsMemory(0, read), token).ConfigureAwait(false);
                    await response.Body.FlushAsync(token).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    return WriteFailed(ex, idle.Token);
                }

                idle.CancelAfter(idleTimeout);
                ArrayPool<byte>.Shared.Return(buffer);
                buffer = null;
            }
        }
        finally
        {
            if (buffer is not null)
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }
    }

    private static StreamingCopyOutcome ReadFailed(Exception exception, CancellationToken idle,
        CancellationToken aborted) =>
        new(aborted.IsCancellationRequested ? StreamingCopyResult.ClientAborted
            : exception is OperationCanceledException && idle.IsCancellationRequested ? StreamingCopyResult.IdleTimeout
            : StreamingCopyResult.UpstreamFailure, exception);

    // Sınır önce denetlenir: iptal edilen yazmada Kestrel bağlantıyı kendisi keser ve RequestAborted da iptal olur.
    private static StreamingCopyOutcome WriteFailed(Exception exception, CancellationToken idle) =>
        new(idle.IsCancellationRequested ? StreamingCopyResult.IdleTimeout : StreamingCopyResult.ClientAborted,
            exception);
}
