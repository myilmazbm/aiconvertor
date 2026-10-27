using System.Collections.Concurrent;
using AiConvertor.Api.Contracts.Workers;
using AiConvertor.Core.Sync;

namespace AiConvertor.ControlPlane.Sync;

/// <summary>
/// Bir Worker'ın bu kontrol düzlemi sürecinde aldığı son rapor (docs/yonetim-api.md "Worker durumu ve dağıtım sonucu").
/// </summary>
/// <param name="LastSeen">Raporun alındığı an (TimeProvider).</param>
/// <param name="Applied">Rapordaki <c>applied_revision</c>.</param>
/// <param name="AppliedSince">İzleyicinin bu <paramref name="Applied"/> değerini ilk gördüğü an; değer yoksa null.</param>
/// <param name="Rejected">Rapordaki <c>rejected_revision</c>.</param>
/// <param name="Code">Rapordaki <c>rejected_code</c>.</param>
/// <param name="Schema">Rapordaki <c>max_schema_version</c>.</param>
/// <param name="Address">Raporun geldiği bağlantının uzak IP'si (metin).</param>
/// <param name="AppliedIdentityGeneration">Rapordaki <c>applied_identity_generation</c>.</param>
/// <param name="RejectedIdentityGeneration">Rapordaki <c>rejected_identity_generation</c>.</param>
/// <param name="RejectedIdentityCode">Rapordaki <c>rejected_identity_code</c>.</param>
internal sealed record WorkerReportState(
    DateTimeOffset LastSeen,
    long? Applied,
    DateTimeOffset? AppliedSince,
    long? Rejected,
    string? Code,
    int Schema,
    string? Address,
    long? AppliedIdentityGeneration = null,
    long? RejectedIdentityGeneration = null,
    string? RejectedIdentityCode = null);

/// <summary>
/// Worker raporlarının bellek içi izleyicisi (MR-14). Anahtar (ortam, Worker id)'dir. Depoya yazılmaz (4M-11): CP
/// yeniden başlayınca boştur ve Worker'lar ilk rapora dek <c>never_reported</c> görünür. Kayıtlar yalnız yönlendiricinin
/// yetkilendirdiği Worker'lardan gelir; iptal kaydı siler, bu yüzden bellek kayıtlı Worker sayısıyla sınırlıdır.
/// </summary>
/// <remarks>
/// İptal–rapor yarışı (5G-2): rapor isteği yetkilendirmeden sonra, en geç istek süresi kadar gecikmeyle yazar; arada
/// yapılan bir iptalin sildiği kaydı yeniden eklerdi. <see cref="Remove"/> bu yüzden (ortam, id) için bir mezar taşı
/// yazar ve <see cref="Record"/> mezar taşı olan kimliği yazmaz. <see cref="TombstoneLifetime"/>'tan eski mezar taşları
/// <see cref="Record"/> ya da <see cref="Remove"/> çağrısında silinir; bellek yalnız son 5 dakikadaki iptallerle büyür.
/// </remarks>
internal sealed class WorkerStatusTracker(TimeProvider time)
{
    /// <summary>Mezar taşının ömrü; bundan eski mezar taşları silinir.</summary>
    internal static readonly TimeSpan TombstoneLifetime = TimeSpan.FromMinutes(5);

    private readonly ConcurrentDictionary<(string Environment, string WorkerId), WorkerReportState> _states = new();
    private readonly ConcurrentDictionary<(string Environment, string WorkerId), DateTimeOffset> _tombstones = new();

    /// <summary>Silinmemiş mezar taşlarının sayısı. Yalnız testler.</summary>
    internal int Tombstones => _tombstones.Count;

    /// <summary>Worker'ın son raporu; bu süreçte rapor yoksa null.</summary>
    public WorkerReportState? Get(string environment, string workerId) =>
        _states.TryGetValue((environment, workerId), out var state) ? state : null;

    /// <summary>
    /// Raporu yazar; iptal edilmiş (mezar taşı olan) kimliğin raporu yazılmaz.
    /// <see cref="WorkerReportState.AppliedSince"/> uygulanan revizyon değişince <paramref name="now"/> olur, aynı
    /// kaldıkça korunur.
    /// </summary>
    public void Record(string environment, string workerId, WorkerReport report, DateTimeOffset now, string? address)
    {
        ArgumentNullException.ThrowIfNull(report);
        PruneTombstones();
        var key = (environment, workerId);
        if (_tombstones.ContainsKey(key))
        {
            return;
        }

        _states.AddOrUpdate(key,
            static (_, arg) => Next(null, arg.report, arg.now, arg.address),
            static (_, previous, arg) => Next(previous, arg.report, arg.now, arg.address),
            (report, now, address));

        // Remove mezar taşını kaydı silmeden önce yazar: denetimle yazma arasına giren bir iptalin mezar taşı burada
        // görülür ve yazılan kayıt geri alınır. Kilit gerekmez.
        if (_tombstones.ContainsKey(key))
        {
            _states.TryRemove(key, out _);
        }
    }

    /// <summary>Worker'ın kaydını siler ve kimliğe mezar taşı yazar (iptal); an TimeProvider'dandır.</summary>
    public void Remove(string environment, string workerId)
    {
        PruneTombstones();
        var key = (environment, workerId);
        _tombstones[key] = time.GetUtcNow();
        _states.TryRemove(key, out _);
    }

    /// <summary>
    /// Durum kuralı. Nedenler bu sırayla eklenir: <c>never_reported</c> (rapor yok), <c>heartbeat_lost</c>
    /// (<c>now − last_seen &gt; DegradedAfter</c>), <c>revision_behind</c> (etkin &gt; 0 ve uygulanan ≠ etkin, null
    /// dahil), <c>revision_rejected</c> (etkin &gt; 0 ve reddedilen = etkin), <c>identity_rejected</c> (güncel kimlik
    /// nesli &gt; 0 ve reddedilen nesil = güncel nesil). Neden yoksa <c>in_sync</c>, varsa <c>degraded</c>.
    /// </summary>
    /// <param name="state">Worker'ın son raporu; yoksa null.</param>
    /// <param name="active">Ortamın etkin revizyonu; yoksa 0.</param>
    /// <param name="identityGeneration">Ortamın güncel kimlik nesli; yoksa 0. Etkin revizyonla aynı okumadandır.</param>
    /// <param name="now">Değerlendirme anı (TimeProvider).</param>
    internal static (string Status, IReadOnlyList<string> Reasons) Evaluate(WorkerReportState? state, long active,
        long identityGeneration, DateTimeOffset now)
    {
        var reasons = new List<string>(WorkerStatusReasons.All.Count);
        if (state is null)
        {
            reasons.Add(WorkerStatusReasons.NeverReported);
        }
        else if (now - state.LastSeen > SyncProtocol.DegradedAfter)
        {
            reasons.Add(WorkerStatusReasons.HeartbeatLost);
        }

        // Revizyonsuz ortamda Worker'ın geride kalabileceği bir hedef yoktur.
        if (active > 0 && state?.Applied != active)
        {
            reasons.Add(WorkerStatusReasons.RevisionBehind);
        }

        if (active > 0 && state?.Rejected == active)
        {
            reasons.Add(WorkerStatusReasons.RevisionRejected);
        }

        // Güncel nesli reddeden Worker eski kümeyle çalışır; iptal sessizce kaybolmasın diye görünür olur. Nesil yeniden
        // artınca reddedilen nesil güncel olmaktan çıkar ve neden kalkar.
        if (identityGeneration > 0 && state?.RejectedIdentityGeneration == identityGeneration)
        {
            reasons.Add(WorkerStatusReasons.IdentityRejected);
        }

        return (reasons.Count == 0 ? WorkerStatuses.InSync : WorkerStatuses.Degraded, reasons);
    }

    private static WorkerReportState Next(WorkerReportState? previous, WorkerReport report, DateTimeOffset now,
        string? address)
    {
        var appliedSince = report.AppliedRevision is null ? (DateTimeOffset?)null
            : previous is { AppliedSince: { } since } && previous.Applied == report.AppliedRevision ? since
            : now;
        return new WorkerReportState(now, report.AppliedRevision, appliedSince, report.RejectedRevision,
            report.RejectedCode, report.MaxSchemaVersion, address, report.AppliedIdentityGeneration,
            report.RejectedIdentityGeneration, report.RejectedIdentityCode);
    }

    // Numaralandırma kilitsizdir (Count ve IsEmpty bütün kilitleri alır). Yalnız değişmemiş mezar taşı silinir: aynı
    // kimliğin yeniden iptali yeni bir an yazmışsa korunur.
    private void PruneTombstones()
    {
        var now = time.GetUtcNow();
        foreach (var tombstone in _tombstones)
        {
            if (now - tombstone.Value > TombstoneLifetime)
            {
                _tombstones.TryRemove(tombstone);
            }
        }
    }
}
