using System.Runtime.CompilerServices;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// Akışla gelen istek gövdesini olduğu gibi geçirir; okunmaya başlandığını izler (FR-2.6) ve ilk okumada isteğin
/// deadline'ını kapatır. Deadline'ı olan ya da yeniden deneyebilen rotada, tamponlanmamış gövdede kurulur. Yanıt ön
/// okuması açıkken (K-039) ve <c>stream_idle_timeout_seconds</c> yazılmış rotada (K-042 (j)) her tamponlanmamış gövdede
/// kurulur ve gövdenin sonunun okunduğunu da izler (9cG-2). Okunmaya başlanmış akışlı gövde hiçbir zaman yeniden
/// gönderilmez. İç akışın sahibi değildir ve onu kapatmaz.
/// </summary>
internal sealed class ReplayGuardStream : Stream
{
    private readonly Stream _inner;
    private readonly RequestDeadline? _deadline;
    private readonly bool _trackEnd;

    // YARP'ın gövde kopyası başka bir thread'de okur; döngü ve transformer değeri okuma anında görmelidir.
    private volatile bool _readStarted;
    private volatile bool _ended;

    /// <param name="inner">Sarılan akışlı istek gövdesi.</param>
    /// <param name="deadline">
    /// İlk okuma çağrısında kapatılacak deadline; yoksa null. Gövde aktarımı deadline'ın dışındadır: okunmaya başlanmış
    /// gövde yeniden gönderilmediği için bu noktadan sonra yeni deneme olmaz.
    /// </param>
    /// <param name="trackEnd">
    /// Gövdenin sonunun okunduğunu izler (<see cref="Ended"/>; yanıt ön okumasının ve SSE sınırının koşulu). False iken
    /// okumalar iç akışa sarmalanmadan geçer: davranış ve ayırma değişmez.
    /// </param>
    public ReplayGuardStream(Stream inner, RequestDeadline? deadline = null, bool trackEnd = false)
    {
        ArgumentNullException.ThrowIfNull(inner);
        _inner = inner;
        _deadline = deadline;
        _trackEnd = trackEnd;
    }

    /// <summary>İlk okuma çağrısında (sonucu ne olursa olsun) true olur ve bir daha false olmaz.</summary>
    public bool ReadStarted => _readStarted;

    /// <summary>
    /// Gövdenin sonu okundu: boş olmayan tampona yapılan bir okuma 0 döndü ya da kopyalama tamamlandı. Yalnız
    /// <c>trackEnd</c> ile kurulan akışta true olabilir; bir daha false olmaz. Sıfır baytlık okuma (YARP'ın veri bekleme
    /// okuması) sonu bildirmez.
    /// </summary>
    public bool Ended => _ended;

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override int Read(byte[] buffer, int offset, int count) =>
        Observe(Started()._inner.Read(buffer, offset, count), count);

    public override int Read(Span<byte> buffer) => Observe(Started()._inner.Read(buffer), buffer.Length);

    public override int ReadByte()
    {
        var value = Started()._inner.ReadByte();
        if (value < 0)
        {
            MarkEnded();
        }

        return value;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        _trackEnd
            ? ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask()
            : Started()._inner.ReadAsync(buffer, offset, count, cancellationToken);

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        var read = Started()._inner.ReadAsync(buffer, cancellationToken);
        if (!_trackEnd || buffer.IsEmpty)
        {
            return read;
        }

        return ObserveAsync(read, buffer.Length);
    }

    public override void CopyTo(Stream destination, int bufferSize)
    {
        Started()._inner.CopyTo(destination, bufferSize);
        MarkEnded();
    }

    public override Task CopyToAsync(Stream destination, int bufferSize, CancellationToken cancellationToken) =>
        _trackEnd
            ? CopyAndMarkAsync(destination, bufferSize, cancellationToken)
            : Started()._inner.CopyToAsync(destination, bufferSize, cancellationToken);

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    private ReplayGuardStream Started()
    {
        // Disarm idempotenttir: eşzamanlı ilk okumada iki kez çağrılması zararsızdır; kilit gerekmez.
        if (!_readStarted)
        {
            _readStarted = true;
            _deadline?.Disarm();
        }

        return this;
    }

    // Boş olmayan tampona 0 dönen okuma akışın sonudur.
    private int Observe(int read, int requested)
    {
        if (read == 0 && requested > 0)
        {
            MarkEnded();
        }

        return read;
    }

    private void MarkEnded()
    {
        if (_trackEnd)
        {
            _ended = true;
        }
    }

    // Okuma havuzlu durum makinesiyle izlenir: eşzamanlı biten okuma ayırmadan döner, bekleyen okuma havuzdan kutu
    // alır. Açık kipte okuma başına ayırma yapılmaz.
    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<int> ObserveAsync(ValueTask<int> read, int requested) =>
        Observe(await read.ConfigureAwait(false), requested);

    private async Task CopyAndMarkAsync(Stream destination, int bufferSize, CancellationToken cancellationToken)
    {
        await Started()._inner.CopyToAsync(destination, bufferSize, cancellationToken).ConfigureAwait(false);
        MarkEnded();
    }
}
