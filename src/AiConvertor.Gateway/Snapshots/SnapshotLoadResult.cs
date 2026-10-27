using AiConvertor.Core.Configuration;

namespace AiConvertor.Gateway.Snapshots;

/// <summary>Bir snapshot yükleme denemesinin sonucu.</summary>
internal enum SnapshotLoadStatus
{
    /// <summary>Yeni revizyon derlendi ve etkinleşti.</summary>
    Applied,

    /// <summary>İçerik son uygulanan ya da son reddedilen içerikle aynı; hiçbir şey değişmedi.</summary>
    Unchanged,

    /// <summary>İçerik okunamadı, geçersiz ya da derlenemedi; önceki revizyon etkin kalır.</summary>
    Rejected,

    /// <summary>Snapshot dosyası yok; önceki revizyon (varsa) etkin kalır.</summary>
    Missing,
}

/// <summary>
/// Yükleme sonucu. <see cref="Revision"/> yalnız <see cref="SnapshotLoadStatus.Applied"/>'da, <see cref="Errors"/>
/// yalnız <see cref="SnapshotLoadStatus.Rejected"/>'da doludur.
/// </summary>
internal sealed record SnapshotLoadResult(SnapshotLoadStatus Status, long? Revision, IReadOnlyList<ConfigError> Errors)
{
    private const string RootPath = "$";

    public static SnapshotLoadResult Unchanged { get; } = new(SnapshotLoadStatus.Unchanged, null, []);

    public static SnapshotLoadResult Missing { get; } = new(SnapshotLoadStatus.Missing, null, []);

    public static SnapshotLoadResult Applied(long revision) => new(SnapshotLoadStatus.Applied, revision, []);

    public static SnapshotLoadResult Rejected(IReadOnlyList<ConfigError> errors)
    {
        ArgumentNullException.ThrowIfNull(errors);
        if (errors.Count == 0)
        {
            throw new ArgumentException("A rejected result carries at least one error.", nameof(errors));
        }

        return new(SnapshotLoadStatus.Rejected, null, errors);
    }

    /// <summary>Dosya düzeyindeki <c>snapshot_*</c> hataları içindir; hata yolu belgenin köküdür.</summary>
    public static SnapshotLoadResult Rejected(string code, string message) =>
        Rejected([new ConfigError(RootPath, code, message)]);
}
