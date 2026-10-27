using AiConvertor.Core.Sync;

namespace AiConvertor.Api.Contracts.Workers;

// Enum benzeri alanlar sözleşmede dizedir (Common/ContractConstants.cs): istemciler bilinmeyen değerleri yok sayar ve
// aynı ana sürümde yeni değer eklemek kırıcı değildir. Karşılaştırmalar ordinal yapılır.

/// <summary>Worker durumu (<see cref="WorkerSummary.Status"/>): neden yoksa <see cref="InSync"/>, varsa <see cref="Degraded"/>.</summary>
public static class WorkerStatuses
{
    public const string InSync = "in_sync";

    public const string Degraded = "degraded";

    /// <summary>Tüm durumlar.</summary>
    public static IReadOnlyList<string> All { get; } = [InSync, Degraded];
}

/// <summary>Degraded nedenleri; <see cref="WorkerSummary.Reasons"/> bu sırayla yazılır.</summary>
public static class WorkerStatusReasons
{
    public const string NeverReported = "never_reported";

    public const string HeartbeatLost = "heartbeat_lost";

    public const string RevisionBehind = "revision_behind";

    public const string RevisionRejected = "revision_rejected";

    /// <summary>Worker ortamın güncel kimlik kümesi neslini reddetti.</summary>
    public const string IdentityRejected = "identity_rejected";

    /// <summary>Tüm nedenler, <see cref="WorkerSummary.Reasons"/> sırasıyla.</summary>
    public static IReadOnlyList<string> All { get; } =
        [NeverReported, HeartbeatLost, RevisionBehind, RevisionRejected, IdentityRejected];
}

/// <summary>Bir Worker'ın bir revizyondaki sonucu (<see cref="WorkerDeploymentResult.Result"/>).</summary>
public static class WorkerDeploymentResults
{
    public const string Applied = "applied";

    public const string Pending = "pending";

    public const string Rejected = "rejected";

    /// <summary>Tüm sonuçlar.</summary>
    public static IReadOnlyList<string> All { get; } = [Applied, Pending, Rejected];
}

/// <summary>Revizyonun toplu dağıtım sonucu (<see cref="RevisionWorkerResults.Status"/>, FR-12.5).</summary>
public static class WorkerDeploymentStatuses
{
    public const string Succeeded = "succeeded";

    public const string Failed = "failed";

    public const string Pending = "pending";

    /// <summary>Tüm toplu sonuçlar.</summary>
    public static IReadOnlyList<string> All { get; } = [Succeeded, Failed, Pending];

    /// <summary>
    /// Worker sonuçlarından toplu sonuç: en az bir Worker <c>rejected</c> ise <see cref="Failed"/>; Worker varsa ve
    /// hepsi <c>applied</c> ise <see cref="Succeeded"/>; diğer durumlarda (Worker yoksa da) <see cref="Pending"/>.
    /// </summary>
    /// <remarks>
    /// FR-12.5: revizyon bütün Worker'larda uygulanmadıkça başarılı sayılmaz. Worker'sız ortamda "hepsi uygulandı"
    /// boş yere doğru olurdu; bu yüzden sonuç bekliyordur. Bilinmeyen sonuç değeri de başarı saymaz.
    /// </remarks>
    public static string Of(IReadOnlyList<WorkerDeploymentResult> workers)
    {
        ArgumentNullException.ThrowIfNull(workers);
        var allApplied = workers.Count > 0;
        foreach (var worker in workers)
        {
            if (string.Equals(worker.Result, WorkerDeploymentResults.Rejected, StringComparison.Ordinal))
            {
                return Failed;
            }

            allApplied &= string.Equals(worker.Result, WorkerDeploymentResults.Applied, StringComparison.Ordinal);
        }

        return allApplied ? Succeeded : Pending;
    }
}

/// <summary>Kayıt token'ı ömrünün sınırları (<see cref="EnrollmentTokenRequest.TtlSeconds"/>, saniye).</summary>
public static class EnrollmentTokenLimits
{
    /// <summary><see cref="EnrollmentTokenRequest.TtlSeconds"/> verilmediğinde kullanılan ömür.</summary>
    public const int DefaultTtlSeconds = 900;

    public const int MinTtlSeconds = 60;

    /// <summary>Üst sınır iç protokolün sabitinden türetilir; iki yerde yazılmaz.</summary>
    public const int MaxTtlSeconds = SyncProtocol.EnrollmentTokenMaxLifetimeSeconds;
}
