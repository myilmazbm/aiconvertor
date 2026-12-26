namespace AiConvertor.Gateway.Upstreams;

/// <summary>
/// Bir (proxy, hedef) çiftinin bağlantı kapısı (FR-2.7, K-042 (i)): Worker'da o hedefe aynı anda bağlantı kullandırılan
/// istek sayısını <c>max_connections</c> ile sınırlar. Yer yoksa istek geliş sırasıyla (FIFO) bekler.
/// <see cref="UpstreamStateRegistry"/>'de tutulur ve snapshot takasını atlatır. Yer varken alım ayırma yapmaz; bekleyen
/// nesnesi ve zamanlayıcı yalnız sıraya girince kurulur. Kurallar: docs/snapshot-bicimi.md → "Bağlantı kapısı".
/// </summary>
internal sealed class ConnectionGate
{
    private readonly TimeProvider _timeProvider;

    // Kilit altında yalnız sayaç ve sıra değişir. Yer verme, süre dolması ve iptal aynı kilitte karara bağlanır: kararı
    // bekleyeni sıradan ilk çıkaran verir. Bekleyenin devamı kilit içinde koşmaz (RunContinuationsAsynchronously).
    private readonly Lock _lock = new();
    private readonly LinkedList<Waiter> _waiters = new();
    private int _limit;
    private int _inUse;

    public ConnectionGate(int limit, TimeProvider timeProvider)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        ArgumentNullException.ThrowIfNull(timeProvider);
        _limit = limit;
        _timeProvider = timeProvider;
    }

    /// <summary>Yalnız testler: şu an tutulan yer sayısı.</summary>
    internal int InUse => Volatile.Read(ref _inUse);

    /// <summary>Yalnız testler: geçerli sınır.</summary>
    internal int Limit => Volatile.Read(ref _limit);

    /// <summary>Yalnız testler: sırada bekleyen istek sayısı.</summary>
    internal int Waiting
    {
        get
        {
            lock (_lock)
            {
                return _waiters.Count;
            }
        }
    }

    /// <summary>
    /// Bir yer alır; yer yoksa en çok <paramref name="timeout"/> bekler. <c>true</c> dönüşü <see cref="Release"/> ile tam
    /// bir kez bırakılır. Yer verildikten sonra gelen iptal sonucu değiştirmez: çağıran yeri bırakır.
    /// </summary>
    /// <returns><c>true</c> yer alındı; <c>false</c> süre doldu.</returns>
    /// <exception cref="OperationCanceledException">Yer alınmadan iptal edildi; istek sıradan çıktı.</exception>
    public ValueTask<bool> AcquireAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        // Sıraya girdikten sonra zamanlayıcı kurulumu hata vermesin diye süre önceden denetlenir.
        ArgumentOutOfRangeException.ThrowIfLessThan(timeout, TimeSpan.Zero);
        if (cancellationToken.IsCancellationRequested)
        {
            return ValueTask.FromCanceled<bool>(cancellationToken);
        }

        Waiter waiter;
        lock (_lock)
        {
            // Yer açılınca bekleyenler aynı kilitte ilerler; bu yüzden boş yer varken bekleyen yoktur.
            if (_inUse < _limit)
            {
                _inUse++;
                return new ValueTask<bool>(true);
            }

            waiter = new Waiter(this);
            _waiters.AddLast(waiter.Node);
        }

        return new ValueTask<bool>(WaitAsync(waiter, timeout, cancellationToken));
    }

    /// <summary>Alınan yeri bırakır ve sıradaki bekleyene verir. Her başarılı alım için tam bir kez çağrılır.</summary>
    public void Release()
    {
        lock (_lock)
        {
            _inUse--;
            GrantLocked();
        }
    }

    /// <summary>
    /// Sınırı değiştirir ve açılan yerleri bekleyenlere sırayla verir. Düşen sınır tutulan yerleri geri almaz: kullanım yeni
    /// sınırın altına inene kadar yer verilmez.
    /// </summary>
    public void SetLimit(int limit)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        lock (_lock)
        {
            _limit = limit;
            GrantLocked();
        }
    }

    private void GrantLocked()
    {
        while (_inUse < _limit && _waiters.First is { } first)
        {
            _waiters.Remove(first);
            _inUse++;
            first.Value.TrySetResult(true);
        }
    }

    private async Task<bool> WaitAsync(Waiter waiter, TimeSpan timeout, CancellationToken cancellationToken)
    {
        // İkisi de kilit dışında kurulur: dolmuş süre ya da iptal edilmiş belirteç geri çağrıyı burada çalıştırabilir.
        using var timer = _timeProvider.CreateTimer(static state => ((Waiter)state!).Expire(), waiter, timeout,
            Timeout.InfiniteTimeSpan);
        using var registration = cancellationToken.UnsafeRegister(
            static (state, token) => ((Waiter)state!).Cancel(token), waiter);
        return await waiter.Task.ConfigureAwait(false);
    }

    // false: bekleyenin sonucu önceden belli oldu.
    private bool TryLeave(Waiter waiter)
    {
        lock (_lock)
        {
            if (waiter.Node.List is null)
            {
                return false;
            }

            _waiters.Remove(waiter.Node);
            return true;
        }
    }

    private sealed class Waiter : TaskCompletionSource<bool>
    {
        private readonly ConnectionGate _gate;

        public Waiter(ConnectionGate gate)
            : base(TaskCreationOptions.RunContinuationsAsynchronously)
        {
            _gate = gate;
            Node = new LinkedListNode<Waiter>(this);
        }

        /// <summary>Sıradaki düğüm; <c>List</c> null ise bekleyen sıradan çıkmıştır.</summary>
        public LinkedListNode<Waiter> Node { get; }

        public void Expire()
        {
            if (_gate.TryLeave(this))
            {
                TrySetResult(false);
            }
        }

        public void Cancel(CancellationToken cancellationToken)
        {
            if (_gate.TryLeave(this))
            {
                TrySetCanceled(cancellationToken);
            }
        }
    }
}
