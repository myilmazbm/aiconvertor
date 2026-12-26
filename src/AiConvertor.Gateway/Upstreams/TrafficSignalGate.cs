using AiConvertor.Core.Configuration;

namespace AiConvertor.Gateway.Upstreams;

/// <summary>
/// Bir upstream'in trafik sinyalleriyle (pasif dışlama ve devre kesici) aynı anda kapatılabilecek primary hedeflerinin
/// ortak tavanı (3G-5, K-019 notu): primary sayısının <see cref="UpstreamDefaults.PassiveMaxEjectionPercent"/>'i, en az
/// bir hedef. Pasif dışlanmış ya da devresi tutulan (açık ya da yarım açık) primary'ler birlikte sayılır; böylece aktif
/// sağlıklı ve farklı adresli primary sayısı tavandan büyük olduğu sürece istemcinin tetikleyebildiği 5xx ya da zaman
/// aşımı, iki sinyalin birleşimiyle de bütün primary'leri kapatamaz. Panik modu değildir: aktif sağlık tavana tabi
/// değildir ve sayılmaz; iki primary'den biri aktif sağlıksızken öteki de kapanabilir. failover_only hedefler tavansızdır.
/// </summary>
/// <remarks>
/// Dışlama ve devre açma kararı bu kapının kilidi altında verilir ve yazılır; çağıran hedefin kilidini tutar. Kilit sırası
/// hedef → kapıdır; kapı diğer hedeflerin kilidini almaz ve onların durumunu kilitsiz okur. Diğer hedeflerin sayıyı
/// artıran geçişleri de bu kilit altında olur; kilitsiz geçişler (kapanma, sürenin dolması) sayıyı yalnız azaltır.
/// </remarks>
internal sealed class TrafficSignalGate
{
    private readonly TargetState[] _primaries;
    private readonly Lock _lock = new();

    /// <param name="primaries">Upstream'in primary hedef durumları; aynı nesne birden çok kez verilirse bir kez sayılır.</param>
    public TrafficSignalGate(IEnumerable<TargetState> primaries)
    {
        ArgumentNullException.ThrowIfNull(primaries);
        _primaries = [.. new HashSet<TargetState>(primaries, ReferenceEqualityComparer.Instance)];
        Ceiling = Math.Max(1, _primaries.Length * UpstreamDefaults.PassiveMaxEjectionPercent / 100);
    }

    /// <summary>Aynı anda dışlanmış ya da devresi tutulan en çok primary sayısı: ⌊n / 2⌋, en az 1.</summary>
    public int Ceiling { get; }

    /// <summary>
    /// Hedefin dışlanması tavanı aşmıyorsa dışlamayı <paramref name="until"/>'e kadar yazar ve true döner. Yalnız dışlama
    /// anında, hedefin kilidi tutulurken çağrılır.
    /// </summary>
    public bool TryEject(TargetState target, DateTimeOffset until, DateTimeOffset now, in TargetPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(target);
        lock (_lock)
        {
            if (!HasRoom(target, policy, now.UtcTicks))
            {
                return false;
            }

            target.EjectedUntil = until;
            return true;
        }
    }

    /// <summary>
    /// Kapalı devrenin açılması tavanı aşmıyorsa devreyi açar ve true döner. Yalnız eşik aşıldığında, hedefin kilidi
    /// tutulurken çağrılır.
    /// </summary>
    public bool TryOpenCircuit(TargetState target, DateTimeOffset now, in TargetPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(target);
        var nowTicks = now.UtcTicks;
        lock (_lock)
        {
            if (!HasRoom(target, policy, nowTicks))
            {
                return false;
            }

            target.OpenCircuitLocked(nowTicks);
            return true;
        }
    }

    // Hedef zaten kapalıysa (ör. dışlanmışken devresi açılıyor) kapalı hedef sayısı değişmez ve izin verilir. Aksi halde
    // diğer kapalı primary'ler tavandan az olmalıdır.
    private bool HasRoom(TargetState target, in TargetPolicy policy, long nowTicks)
    {
        if (target.IsOutOfRotation(policy, nowTicks))
        {
            return true;
        }

        var closed = 0;
        foreach (var primary in _primaries)
        {
            if (!ReferenceEquals(primary, target) && primary.IsOutOfRotation(policy, nowTicks) && ++closed >= Ceiling)
            {
                return false;
            }
        }

        return true;
    }
}
