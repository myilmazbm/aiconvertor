namespace AiConvertor.Core.Security;

/// <summary>
/// Yerine yenisi konan TLS sertifikalarının emeklilik listesi (6cM2-3): emekli öğe, <see cref="Retire"/>'dan gecikme
/// kadar sonra (TimeProvider zamanlayıcısıyla) bırakma temsilcisine verilir. O ana dek başlamış el sıkışmalar bitmiştir.
/// Kontrol düzleminin iç dinleyici ve yönetim sertifikaları ile Gateway'in upstream istemci kimlikleri
/// (<c>UpstreamClientIdentities</c>) bunu kullanır; süre <see cref="TlsCertificates.RetirementDelay"/>'dir.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>İş parçacığı güvenlidir. Her öğe bir kez bırakılır: süre dolumu ile <see cref="Dispose"/> yarışırsa listeden
/// çıkaran bırakır. Bırakma kilit dışında çağrılır.</item>
/// <item>Bırakma temsilcisinin istisnası yutulur; öteki öğelerin bırakılması sürer. Temsilci yalnız kendi kaynağını
/// bırakmalıdır; istisnayı loglamak çağıranın işidir.</item>
/// <item><see cref="Dispose"/> bekleyen her öğeyi hemen bırakır; ondan sonraki <see cref="Retire"/> öğeyi hemen bırakır.</item>
/// <item>Zamanlayıcı çağıranın yürütme bağlamını tutmaz: emeklilik bir isteğin (ör. el sıkışma geri çağrısı) içinde
/// başlayabilir.</item>
/// </list>
/// </remarks>
/// <typeparam name="T">Emekli öğenin tipi (ör. sertifika ya da sertifikayı taşıyan kayıt).</typeparam>
public sealed class RetiredCertificates<T> : IDisposable
    where T : class
{
    private readonly TimeProvider _time;
    private readonly TimeSpan _delay;
    private readonly Action<T> _release;
    private readonly Lock _gate = new();
    private readonly List<Entry> _pending = [];
    private bool _disposed;

    /// <param name="time">Gecikmenin saati; testlerde sahte saat.</param>
    /// <param name="delay">Emeklilikten bırakmaya geçen süre; sıfırdan büyük.</param>
    /// <param name="release">Öğeyi bırakan temsilci (ör. <see cref="TlsCertificates.Release"/>).</param>
    /// <exception cref="ArgumentNullException"><paramref name="time"/> ya da <paramref name="release"/> null.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="delay"/> sıfır ya da negatif.</exception>
    public RetiredCertificates(TimeProvider time, TimeSpan delay, Action<T> release)
    {
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(release);

        // Sıfır gecikmede sahte saatin zamanlayıcısı kurulurken eşzamanlı çalışabilir; emeklilik süresi her zaman pozitiftir.
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(delay, TimeSpan.Zero);
        _time = time;
        _delay = delay;
        _release = release;
    }

    /// <summary>Emekli olmuş ama henüz bırakılmamış öğe sayısı.</summary>
    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _pending.Count;
            }
        }
    }

    /// <summary>
    /// Emekli olmuş ama henüz bırakılmamış öğelerden biri <paramref name="predicate"/>'i sağlıyorsa true (ör. yönetim
    /// sertifikasının pin'i, K-037 (b)). Koşul listenin kilidi altında çağrılır: denetlenen öğe bu sırada bırakılmaz. Koşul
    /// kısa ve engellemeyen olmalıdır; istisnası çağırana geçer.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="predicate"/> null.</exception>
    public bool Any(Func<T, bool> predicate)
    {
        ArgumentNullException.ThrowIfNull(predicate);
        lock (_gate)
        {
            foreach (var entry in _pending)
            {
                if (predicate(entry.Item))
                {
                    return true;
                }
            }

            return false;
        }
    }

    /// <summary>
    /// Öğeyi emekli eder: gecikme dolunca bırakılır. Liste dispose edildiyse öğe hemen bırakılır.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="item"/> null.</exception>
    public void Retire(T item)
    {
        ArgumentNullException.ThrowIfNull(item);
        lock (_gate)
        {
            if (!_disposed)
            {
                var entry = new Entry(item);
                _pending.Add(entry);
                entry.Timer = CreateTimer(entry);
                return;
            }
        }

        Release(item);
    }

    /// <summary>Bekleyen bütün öğeleri hemen bırakır ve zamanlayıcıları durdurur. İkinci çağrı etkisizdir.</summary>
    public void Dispose()
    {
        Entry[] pending;
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            pending = [.. _pending];
            _pending.Clear();
        }

        foreach (var entry in pending)
        {
            entry.Timer?.Dispose();
            Release(entry.Item);
        }
    }

    // Kilit altında çağrılır. Gecikme pozitif olduğundan geri çağrı kurulum sırasında çalışmaz; çalıştığında kilidi bekler.
    private ITimer CreateTimer(Entry entry)
    {
        var restoreFlow = !ExecutionContext.IsFlowSuppressed();
        if (restoreFlow)
        {
            ExecutionContext.SuppressFlow();
        }

        try
        {
            return _time.CreateTimer(static state =>
            {
                var (owner, due) = ((RetiredCertificates<T>, Entry))state!;
                owner.Expire(due);
            }, (this, entry), _delay, Timeout.InfiniteTimeSpan);
        }
        finally
        {
            if (restoreFlow)
            {
                ExecutionContext.RestoreFlow();
            }
        }
    }

    private void Expire(Entry entry)
    {
        lock (_gate)
        {
            // Dispose önce çalıştıysa öğe orada bırakılmıştır.
            if (!_pending.Remove(entry))
            {
                return;
            }
        }

        entry.Timer?.Dispose();
        Release(entry.Item);
    }

    // Zamanlayıcı geri çağrısından istisna kaçmamalı ve bir öğenin hatası ötekileri durdurmamalıdır.
    private void Release(T item)
    {
        try
        {
            _release(item);
        }
        catch (Exception)
        {
            // Bırakma en iyi çabadır; sonucu öğenin kendisi taşır (ör. dispose edilmiş sertifika).
        }
    }

    private sealed class Entry(T item)
    {
        public T Item { get; } = item;

        public ITimer? Timer { get; set; }
    }
}
