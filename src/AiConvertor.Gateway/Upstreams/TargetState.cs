using AiConvertor.Core.Configuration;

namespace AiConvertor.Gateway.Upstreams;

/// <summary>
/// Bir hedefin <c>(proxy id, hedef URL)</c> anahtarlı çalışma durumu: aktif sağlık bayrağı, pasif dışlama ve adres
/// başına devre kesici (FR-2.4, FR-2.5). <see cref="UpstreamStateRegistry"/>'de tutulur ve snapshot takasını atlatır.
/// Ayarlar her çağrıyla <see cref="TargetPolicy"/> olarak gelir. Ayarsız hedefte çağrılar kilitsizdir; kapalı devrede
/// izin kilitsiz okunur. Durum geçişleri ve pencere sayımı kısa bir kilit altında yapılır. İstek yolunda ayırma yoktur.
/// </summary>
internal sealed class TargetState
{
    private const int Closed = 0;
    private const int Open = 1;
    private const int HalfOpen = 2;

    private readonly Lock _lock = new();

    private volatile bool _activeHealthy = true;

    // Kilitsiz okunan alanlar: dışlama bitişi, devre durumu, açılma anı ve test izninin bitişi (0 = izin yok). Zamanlar
    // UTC tick'tir; long'un volatile okuması 32 bit süreçte de bölünmez.
    private long _ejectedUntilTicks;
    private volatile int _circuit;
    private long _openedAtTicks;
    private long _probeUntilTicks;

    // Pasif sayaç kilit altında yazılır; başarı yolu sıfır sayacı kilitsiz okur ve yazma yapmaz.
    private int _consecutiveFailures;

    // Yalnız kilit altında kullanılır.
    private long _windowStartTicks;
    private int _windowTotal;
    private int _windowFailures;
    private CircuitThresholdType _windowType;

    // Yalnız kilit altında kullanılır: son test izninin numarası ve dönemin (devrenin son açılması ya da kapanmasından
    // sonrasının) ilk numarası. Daha küçük numaralı izin eski döneme aittir.
    private int _probe;
    private int _periodFirstProbe;

    /// <summary>Aktif health check sonucu (T-M3-07); başlangıçta sağlıklıdır.</summary>
    public bool IsActiveHealthy => _activeHealthy;

    /// <summary>Pasif dışlamanın bittiği an; dışlanmamış hedefte geçmiş bir andır.</summary>
    internal DateTimeOffset EjectedUntil
    {
        get => new(Volatile.Read(ref _ejectedUntilTicks), TimeSpan.Zero);

        // Yalnız hedef kilidi tutulurken yazılır (Report ya da onun çağırdığı TrafficSignalGate).
        set => Volatile.Write(ref _ejectedUntilTicks, value.UtcTicks);
    }

    /// <summary>Son test izninin numarası; yalnız testler (numarasız uzantı yöntemleri).</summary>
    internal int LastProbe
    {
        get
        {
            lock (_lock)
            {
                return _probe;
            }
        }
    }

    public void SetActiveHealth(bool healthy) => _activeHealthy = healthy;

    /// <summary>
    /// Hedefe istek göndermek için izin ister. Sırayla: aktif sağlıksız, pasif dışlanmış (yalnız pasif ayarlıysa) ya da
    /// uykudaki açık devre (yalnız devre ayarlıysa) <see cref="TargetPermit.Denied"/> verir. Uykusu biten devrede
    /// yarım açık mod kapalıysa devre kapanır; açıksa tek test isteğine <see cref="TargetPermit.HalfOpenProbe"/> verilir.
    /// Test izni uyku + <paramref name="timeout"/> sonra düşer: sıradaki istek yeni izin alır, önceki istek kesilmez.
    /// Alınan izin <see cref="Report"/> ile tam bir kez, aynı <paramref name="policy"/> ile bildirilir.
    /// </summary>
    /// <param name="timeout">
    /// Rotanın etkin zaman aşımı. İzin ondan uzun sürer. Etkin deadline ondan uzunsa asılı hedefin test isteği izin
    /// düşmeden hatayla biter ve yeni uyku başlatır. Uzun değilse deneme deadline ile sonuçsuz bitebilir: izin bırakılır
    /// ve yeni uyku başlamaz.
    /// </param>
    /// <param name="probe">Test izninin numarası (pozitif); başka izinde 0.</param>
    public TargetPermit TryAcquire(in TargetPolicy policy, DateTimeOffset now, TimeSpan timeout, out int probe)
    {
        probe = 0;
        var nowTicks = now.UtcTicks;
        if (!IsHealthy(policy, nowTicks))
        {
            return TargetPermit.Denied;
        }

        // Devre ayarı kaldırılmış revizyonda açık devre yok sayılır.
        if (policy.Circuit is not { } circuit || _circuit == Closed)
        {
            return TargetPermit.Normal;
        }

        lock (_lock)
        {
            if (_circuit == Closed)
            {
                return TargetPermit.Normal;
            }

            if (nowTicks < _openedAtTicks + circuit.Sleep.Ticks)
            {
                return TargetPermit.Denied;
            }

            if (!circuit.HalfOpen)
            {
                CloseCircuit(nowTicks);
                return TargetPermit.Normal;
            }

            // Spec FR-2.4: uyku bitince tek bir yarım açık test isteği gönderilir. Süresi dolan izin düşmüştür.
            if (nowTicks < _probeUntilTicks)
            {
                return TargetPermit.Denied;
            }

            // Numara taşmaz: sonuçsuz biten her test isteği yeni numara alır ve hedef günlerce yarım açık kalabilir.
            if (_probe == int.MaxValue)
            {
                _probe = 0;
                _periodFirstProbe = 1;
            }

            probe = ++_probe;
            _circuit = HalfOpen;
            Volatile.Write(ref _probeUntilTicks, nowTicks + circuit.Sleep.Ticks + timeout.Ticks);
            return TargetPermit.HalfOpenProbe;
        }
    }

    /// <summary>
    /// <see cref="TryAcquire"/> ile alınan iznin sonucunu işler ve olan geçişleri döndürür. Pasif dışlama ve devrenin
    /// açılması <paramref name="gate"/>'in ortak tavanıyla sınırlanır; null ise (failover hedefleri) sınır yoktur.
    /// Tavan yüzünden açılmayan devre <see cref="TargetTransition.CircuitOpenCapped"/> verir.
    /// <see cref="TargetOutcome.None"/> sayaçları değiştirmez; yarım açık test izninde izni bırakır. Test izninin devre
    /// kararı <paramref name="probe"/> numarasına göredir (<see cref="SettleProbe"/>); eski dönemin izni olağan izin gibi
    /// işlenir.
    /// </summary>
    public TargetTransition Report(TargetOutcome outcome, TargetPermit permit, int probe, in TargetPolicy policy,
        DateTimeOffset now, TrafficSignalGate? gate)
    {
        // Ayarsız politikada iki dal da atlanır: çağrı kilitsiz ve yazmasız None döner.
        if (permit == TargetPermit.Denied)
        {
            return TargetTransition.None;
        }

        var transition = policy.Passive is { } passive
            ? ReportPassive(ForPassive(outcome), policy, passive, now, gate)
            : TargetTransition.None;
        if (policy.Circuit is { } circuit)
        {
            // Eski dönemin numarası bir daha geçerli olmaz; sonucu bu yüzden pencerenin kendi kilidinde işlenebilir.
            transition |= permit == TargetPermit.HalfOpenProbe
                && TryReportProbe(ForCircuit(outcome), probe, now.UtcTicks, out var decision)
                    ? decision
                    : ReportWindow(ForCircuit(outcome), policy, circuit, now, gate);
        }

        return transition;
    }

    /// <summary>
    /// Yarım açık test izninin devre kararını verir (FR-2.4): Success (ve <see cref="TargetOutcome.PassiveOnlyFailure"/>)
    /// devreyi kapatır ve pencereyi sıfırlar, Failure yeni bir uyku başlatır, None izni bırakır. Süresi dolmuş ve yerine
    /// yenisi verilmiş iznin yalnız başarısı işlenir; eski dönemin izni hiçbir şey değiştirmez. Pasif sayacı değiştirmez.
    /// Test isteği bu çağrıyla tamamlanır; aynı denemenin sonucu daha sonra <see cref="Report"/> ile
    /// <see cref="TargetPermit.Normal"/> izniyle bildirilir.
    /// </summary>
    public TargetTransition SettleProbe(TargetOutcome outcome, int probe, DateTimeOffset now)
    {
        TryReportProbe(ForCircuit(outcome), probe, now.UtcTicks, out var transition);
        return transition;
    }

    /// <summary>
    /// Hedef trafik sinyalleriyle kapalı mı (<see cref="TrafficSignalGate"/>'in sayımı): pasif ayarlıysa dışlanmış ya da
    /// devre ayarlıysa devresi tutuluyor. Tutulan devre yarım açıktır ya da açıktır ve uykusu sürer; uykusu biten açık devre
    /// yarım açık modda test isteğini beklediği için tutulur, yarım açık mod kapalıysa ilk istekte kapanacağı için
    /// tutulmaz. Kilitsiz okur.
    /// </summary>
    internal bool IsOutOfRotation(in TargetPolicy policy, long nowTicks)
    {
        if (policy.Passive is not null && nowTicks < Volatile.Read(ref _ejectedUntilTicks))
        {
            return true;
        }

        // Durum açılma anından önce okunur; OpenCircuit açılma anını durumdan önce yazar.
        var state = _circuit;
        return policy.Circuit is { } circuit
            && (state == HalfOpen
                || (state == Open
                    && (circuit.HalfOpen || nowTicks < Volatile.Read(ref _openedAtTicks) + circuit.Sleep.Ticks)));
    }

    /// <summary>
    /// <see cref="TrafficSignalGate.TryOpenCircuit"/>'in devreyi açması; çağıran bu hedefin kilidini ve kapının kilidini
    /// tutar.
    /// </summary>
    internal void OpenCircuitLocked(long nowTicks) => OpenCircuit(nowTicks);

    /// <summary>
    /// Hedefin şu an izin verip vermeyeceğini izin almadan ve durumu değiştirmeden okur (T-M3-08). Uykusu biten
    /// devrede yarım açık mod kapalıysa ya da süren bir test izni yoksa true döner. Sonuç ipucudur; kesin karar
    /// <see cref="TryAcquire"/>'dadır.
    /// </summary>
    public bool IsSelectable(in TargetPolicy policy, DateTimeOffset now)
    {
        var nowTicks = now.UtcTicks;
        return IsHealthy(policy, nowTicks)
            && (policy.Circuit is not { } circuit
                || _circuit == Closed
                || (nowTicks >= Volatile.Read(ref _openedAtTicks) + circuit.Sleep.Ticks
                    && (!circuit.HalfOpen || nowTicks >= Volatile.Read(ref _probeUntilTicks))));
    }

    // TryAcquire ile IsSelectable'ın kilitsiz ön denetimi: aktif sağlık ve pasif dışlama. Pasif ayarı kaldırılmış
    // revizyonda eski dışlama uygulanmaz.
    private bool IsHealthy(in TargetPolicy policy, long nowTicks) =>
        _activeHealthy && (policy.Passive is null || nowTicks >= Volatile.Read(ref _ejectedUntilTicks));

    // failure_statuses dışı 5xx pasif sağlık için hatadır, devre için başarıdır (3G-5).
    private static TargetOutcome ForPassive(TargetOutcome outcome) =>
        outcome == TargetOutcome.PassiveOnlyFailure ? TargetOutcome.Failure : outcome;

    private static TargetOutcome ForCircuit(TargetOutcome outcome) =>
        outcome == TargetOutcome.PassiveOnlyFailure ? TargetOutcome.Success : outcome;

    private TargetTransition ReportPassive(TargetOutcome outcome, in TargetPolicy policy, ResolvedPassive passive,
        DateTimeOffset now, TrafficSignalGate? gate)
    {
        if (outcome != TargetOutcome.Failure)
        {
            // Başarı sayacı sıfırlar; sayaç zaten sıfırsa yazma yapılmaz. None sayacı değiştirmez.
            if (outcome == TargetOutcome.Success && Volatile.Read(ref _consecutiveFailures) != 0)
            {
                lock (_lock)
                {
                    _consecutiveFailures = 0;
                }
            }

            return TargetTransition.None;
        }

        lock (_lock)
        {
            // Dışlamadan önce başlamış isteklerin hataları dışlamayı uzatmaz ve ikinci bir geçiş üretmez.
            if (now.UtcTicks < _ejectedUntilTicks)
            {
                return TargetTransition.None;
            }

            var failures = _consecutiveFailures + 1;
            if (failures < passive.FailureThreshold)
            {
                _consecutiveFailures = failures;
                return TargetTransition.None;
            }

            var until = now + passive.Reactivation;
            if (gate is null)
            {
                EjectedUntil = until;
            }
            else if (!gate.TryEject(this, until, now, policy))
            {
                // Tavan dolu: sayaç eşikte kalır, sonraki hata dışlamayı yeniden dener.
                _consecutiveFailures = passive.FailureThreshold;
                return TargetTransition.None;
            }

            _consecutiveFailures = 0;
            return TargetTransition.Ejected;
        }
    }

    // Numara denetimi ve devre geçişi aynı kilittedir. İzin süren yarım açık döneme ait değilse false döner ve hiçbir şey
    // değişmez.
    private bool TryReportProbe(TargetOutcome outcome, int probe, long nowTicks, out TargetTransition transition)
    {
        transition = TargetTransition.None;
        lock (_lock)
        {
            if (_circuit != HalfOpen || probe < _periodFirstProbe)
            {
                return false;
            }

            if (outcome == TargetOutcome.Success)
            {
                // Geç başarı da hedefin iyileştiğini gösterir; yok sayılsaydı izinden uzun süren yüklemeler devreyi hiç
                // kapatamazdı.
                CloseCircuit(nowTicks);
                transition = TargetTransition.CircuitClosed;
            }
            else if (probe == _probe)
            {
                if (outcome == TargetOutcome.Failure)
                {
                    OpenCircuit(nowTicks);
                    transition = TargetTransition.CircuitOpened;
                }
                else
                {
                    Volatile.Write(ref _probeUntilTicks, 0);
                }
            }

            return true;
        }
    }

    private TargetTransition ReportWindow(TargetOutcome outcome, in TargetPolicy policy, ResolvedCircuit circuit,
        DateTimeOffset now, TrafficSignalGate? gate)
    {
        var nowTicks = now.UtcTicks;

        // Count tipinde başarı hiçbir kararı değiştirmez ve sayılmaz; mutlu yol kilit almaz.
        if (outcome == TargetOutcome.None
            || (outcome == TargetOutcome.Success && circuit.Type == CircuitThresholdType.Count)
            || _circuit != Closed)
        {
            return TargetTransition.None;
        }

        lock (_lock)
        {
            // Devre bu arada başka bir istekle açıldıysa sonuç yok sayılır.
            if (_circuit != Closed)
            {
                return TargetTransition.None;
            }

            // Count tipinde başarılar sayılmadığı için tip değişen revizyonda pencere yeniden başlar; eksik toplam
            // percent kararını bozmaz.
            if (nowTicks >= _windowStartTicks + circuit.Window.Ticks || _windowType != circuit.Type)
            {
                ResetWindow(nowTicks, circuit.Type);
            }

            // Karar her sayımda verilir: percent tipinde en az istek sayısına başarılı bir istekle de ulaşılabilir.
            _windowTotal++;
            if (outcome == TargetOutcome.Failure)
            {
                _windowFailures++;
            }

            var trips = circuit.Type == CircuitThresholdType.Count
                ? _windowFailures >= circuit.Threshold
                : _windowTotal >= circuit.MinimumRequests
                    && (long)_windowFailures * 100 >= (long)circuit.Threshold * _windowTotal;
            if (!trips)
            {
                return TargetTransition.None;
            }

            if (gate is null)
            {
                OpenCircuit(nowTicks);
                return TargetTransition.CircuitOpened;
            }

            if (gate.TryOpenCircuit(this, now, policy))
            {
                return TargetTransition.CircuitOpened;
            }

            // Tavan dolu (3G-5): devre açılmaz ve pencere sıfırlanır. Eşikte kalan pencere her yeni hatada tavana yeniden
            // sorardı; sıfırlama, açılma denemesini yeni bir eşik aşımına bağlar.
            ResetWindow(nowTicks, circuit.Type);
            return TargetTransition.CircuitOpenCapped;
        }
    }

    // Kilit altında çağrılır.
    private void ResetWindow(long nowTicks, CircuitThresholdType type)
    {
        _windowStartTicks = nowTicks;
        _windowTotal = 0;
        _windowFailures = 0;
        _windowType = type;
    }

    // Kilit altında çağrılır. Açılma anı durumdan önce yazılır; durumu kilitsiz okuyan, açılma anını da görür.
    private void OpenCircuit(long nowTicks)
    {
        Volatile.Write(ref _openedAtTicks, nowTicks);
        StartPeriod();
        _circuit = Open;
    }

    // Kilit altında çağrılır.
    private void CloseCircuit(long nowTicks)
    {
        _windowStartTicks = nowTicks;
        _windowTotal = 0;
        _windowFailures = 0;
        StartPeriod();
        _circuit = Closed;
    }

    // Kilit altında çağrılır: süren izni düşürür; verilmiş bütün numaralar eski döneme geçer.
    private void StartPeriod()
    {
        Volatile.Write(ref _probeUntilTicks, 0);
        _periodFirstProbe = _probe + 1;
    }
}

/// <summary><see cref="TargetState.TryAcquire"/> kararı.</summary>
internal enum TargetPermit
{
    /// <summary>Hedef kullanılamaz; istek gönderilmez ve sonuç bildirilmez.</summary>
    Denied,

    /// <summary>Olağan istek.</summary>
    Normal,

    /// <summary>Uykusu biten devredeki numaralı ve süreli yarım açık test isteği.</summary>
    HalfOpenProbe,
}

/// <summary>Bir denemenin hedef durumu için sonucu.</summary>
internal enum TargetOutcome
{
    Success,
    Failure,

    /// <summary>Hedefin sağlığı hakkında bilgi vermeyen sonuç (ör. istemci iptali); sayaçlar değişmez.</summary>
    None,

    /// <summary>
    /// Devre kesicinin <c>failure_statuses</c> listesinde olmayan 5xx (3G-5): pasif sağlık için hata, devre penceresi ve
    /// yarım açık karar için başarıdır.
    /// </summary>
    PassiveOnlyFailure,
}

/// <summary><see cref="TargetState.Report"/> sırasında olan durum geçişleri.</summary>
[Flags]
internal enum TargetTransition
{
    None = 0,
    Ejected = 1,
    CircuitOpened = 2,
    CircuitClosed = 4,

    /// <summary>Eşik aşıldı ama ortak tavan dolu olduğu için devre açılmadı; pencere sıfırlandı (3G-5).</summary>
    CircuitOpenCapped = 8,
}
