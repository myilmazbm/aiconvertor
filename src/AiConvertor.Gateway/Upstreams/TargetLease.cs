namespace AiConvertor.Gateway.Upstreams;

/// <summary>
/// <see cref="UpstreamRuntime.TryAcquirePrimary"/> ya da <see cref="UpstreamRuntime.TryAcquireFailover"/> ile alınan tek
/// denemelik hedef izni. Alınan her lease <see cref="Complete"/> ile tam bir kez tamamlanır; istisna yolunda
/// <see cref="TargetOutcome.None"/> ile. Değer tipidir; istek yolunda ayırma yapmaz.
/// </summary>
internal readonly struct TargetLease
{
    private readonly UpstreamRuntime? _runtime;
    private readonly TargetState? _state;

    // Yarım açık test izninin numarası; olağan izinde 0.
    private readonly int _probe;

    internal TargetLease(UpstreamRuntime runtime, TargetState state, string url, int primaryIndex, int probe)
    {
        _runtime = runtime;
        _state = state;
        Url = url;
        PrimaryIndex = primaryIndex;
        _probe = probe;
    }

    /// <summary>İsteğin iletileceği hedef adresi (sondaki '/' kırpılmış).</summary>
    public string Url { get; }

    /// <summary>Primary hedefin dengeleyici indeksi; failover hedefinde -1.</summary>
    public int PrimaryIndex { get; }

    /// <summary>Hedef durumunun verdiği izin; boş (default) kirada <see cref="TargetPermit.Denied"/>.</summary>
    public TargetPermit Permit => _state is null ? TargetPermit.Denied
        : _probe > 0 ? TargetPermit.HalfOpenProbe
        : TargetPermit.Normal;

    /// <summary>
    /// Denemenin sonucunu hedef durumuna işler ve olan geçişleri döndürür. Pasif dışlama primary hedefte upstream'in
    /// tavanıyla sınırlanır; failover hedefleri tavansızdır. Boş (default) lease hiçbir şey yazmaz.
    /// </summary>
    public TargetTransition Complete(TargetOutcome outcome, DateTimeOffset now) =>
        _state is null || _runtime is null
            ? TargetTransition.None
            : _state.Report(outcome, Permit, _probe, _runtime.Policy, now, PrimaryIndex >= 0 ? _runtime.Gate : null);

    /// <summary>
    /// Yarım açık test izninde devre kararını <paramref name="outcome"/> ile hemen verir ve aynı hedefin
    /// <see cref="TargetPermit.Normal"/> izinli kirasını döndürür. Pasif sayaç değişmez. Başka izinde, boş kirada ya da
    /// devre ayarı olmayan politikada kirayı değiştirmeden döndürür; <paramref name="transition"/> None'dır.
    /// </summary>
    public TargetLease SettleProbe(TargetOutcome outcome, DateTimeOffset now, out TargetTransition transition)
    {
        if (Permit != TargetPermit.HalfOpenProbe || _state is null || _runtime?.Policy.Circuit is null)
        {
            transition = TargetTransition.None;
            return this;
        }

        // Kiranın geri kalanı olağan izindir: deneme sonundaki Complete sonucu pasif sayaca ve devre penceresine işler.
        transition = _state.SettleProbe(outcome, _probe, now);
        return new TargetLease(_runtime, _state, Url, PrimaryIndex, probe: 0);
    }
}
