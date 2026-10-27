using AiConvertor.Core.Configuration;

namespace AiConvertor.Core.Sync;

/// <summary>
/// Snapshot etkinleştirme portu: Gateway uygular, Agent ve Host kullanır. Agent Gateway'e başvurmadan etkinleştirir.
/// </summary>
/// <remarks>
/// Sözleşme:
/// <list type="bullet">
/// <item><see cref="Activate"/> senkrondur ve iş parçacığı güvenlidir.</item>
/// <item>Etkin (ortam, revizyon) çifti snapshot'ınkiyle aynıysa sonuç <see cref="SnapshotActivationStatus.Unchanged"/>'dır;
/// snapshot yeniden derlenmez. Başka bir ortamın aynı numaralı revizyonu uygulanır.</item>
/// <item>Null argüman dışında istisna fırlatmaz: geçersiz snapshot <see cref="SnapshotActivationStatus.Rejected"/> ile
/// döner ve etkin durum değişmez.</item>
/// <item>Etkin çift yalnız <see cref="Active"/> ile, tek okumayla alınır; ortam ve revizyon için ayrı üye yoktur
/// (5b2M-4): ayrı okunan iki değer araya giren bir takasla yırtık bir çift verebilirdi.</item>
/// </list>
/// </remarks>
public interface ISnapshotActivator
{
    /// <summary>
    /// Etkin (ortam, revizyon) çifti; henüz etkinleştirme yoksa null. Uygulayıcı çifti tek okumayla, aynı etkin
    /// snapshot'tan verir: araya giren bir takas yırtık çift üretemez.
    /// </summary>
    SnapshotIdentity? Active { get; }

    /// <summary>Snapshot'ı doğrular, derler ve atomik olarak etkinleştirir.</summary>
    /// <exception cref="ArgumentNullException"><paramref name="snapshot"/> null.</exception>
    SnapshotActivation Activate(ConfigSnapshot snapshot);
}

/// <summary>Etkin snapshot'ın kimliği: ortam ve revizyon.</summary>
/// <param name="Environment">Ortam.</param>
/// <param name="Revision">Revizyon.</param>
public sealed record SnapshotIdentity(string Environment, long Revision);

/// <summary>Etkinleştirmenin sonucu.</summary>
public enum SnapshotActivationStatus
{
    /// <summary>Snapshot etkinleşti.</summary>
    Applied,

    /// <summary>Aynı (ortam, revizyon) zaten etkindi; hiçbir şey değişmedi.</summary>
    Unchanged,

    /// <summary>Snapshot reddedildi; etkin durum değişmedi.</summary>
    Rejected,
}

/// <summary>Bir etkinleştirme çağrısının sonucu.</summary>
/// <param name="Status">Sonuç.</param>
/// <param name="Environment">Snapshot'ın ortamı.</param>
/// <param name="Revision">Snapshot'ın revizyonu.</param>
/// <param name="Errors">Ret nedenleri; yalnız <see cref="SnapshotActivationStatus.Rejected"/>'ta doludur.</param>
public sealed record SnapshotActivation(
    SnapshotActivationStatus Status, string Environment, long Revision, IReadOnlyList<ConfigError> Errors);
