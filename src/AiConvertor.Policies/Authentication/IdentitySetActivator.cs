using AiConvertor.Core.Sync;
using AiConvertor.Identity;
using AiConvertor.Identity.Sets;

namespace AiConvertor.Policies.Authentication;

/// <summary>
/// Worker'ın kimlik kümesi etkinleştiricisi (docs/kimlik.md "Worker'da etkinleştirme"): Agent'tan gelen kümeyi katı
/// okur, kimlik dizinini kurar ve atomik olarak takas eder. Kimlik politikaları istek yolunda dizini kilitsiz okur.
/// </summary>
/// <remarks>
/// Etkinleştirmeler bir kilit altında sıralanır; okuyucular etkin durumu tek bir <see cref="Volatile"/> okumasıyla alır.
/// Dizin ve (ortam, nesil) çifti aynı nesnededir; bu yüzden okuyucu yırtık bir durum görmez. Kimlik politikaları dizini
/// <see cref="ReadyIndex"/> ile, derlendikleri snapshot'ın ortamıyla alır (SPI 1.5 <c>PolicyCreateContext.Environment</c>,
/// K-031 (b) 6cM2-1 notu): etkin kümenin ortamı o ortam değilse dizin verilmez (MR-4). Etkinleştirici snapshot'ı okumaz.
/// </remarks>
public sealed class IdentitySetActivator : IIdentityActivator
{
    private readonly Lock _gate = new();
    private Activation? _activation;

    /// <inheritdoc />
    public IdentitySetIdentity? Active => Volatile.Read(ref _activation)?.Identity;

    /// <summary>Etkin dizin; etkinleştirmeden önce <see cref="IdentityIndex.Empty"/>.</summary>
    internal IdentityIndex Current => Volatile.Read(ref _activation)?.Index ?? IdentityIndex.Empty;

    /// <summary>
    /// Bir küme etkinleşti mi (<see cref="Active"/> null değil). Etkinleştirme geri alınmaz: true görüldükten sonra
    /// <see cref="Current"/> etkinleşmiş bir dizindir.
    /// </summary>
    internal bool IsActivated => Volatile.Read(ref _activation) is not null;

    /// <summary>
    /// Kimlik politikalarının doğruladığı dizin; doğrulanamıyorsa null (503 <c>ERR-501</c>). Etkinleştirme yoksa ya da
    /// etkin kümenin ortamı <paramref name="environment"/>'a ordinal eşit değilse null (MR-4, fail-closed); aksi etkin
    /// dizin. Ayırma yapmaz.
    /// </summary>
    /// <param name="environment">Politikanın derlendiği snapshot'ın ortamı; politika onu kurulumda alır.</param>
    /// <remarks>
    /// Etkinleştirme nesnesi bir kez okunur: dönen dizin karşılaştırılan ortamın dizinidir. Çağıran dizini bir kez okur ve
    /// doğrulamayı onunla yapar.
    /// </remarks>
    internal IdentityIndex? ReadyIndex(string environment)
    {
        var activation = Volatile.Read(ref _activation);
        return activation is not null
               && string.Equals(activation.Identity.Environment, environment, StringComparison.Ordinal)
            ? activation.Index
            : null;
    }

    /// <inheritdoc />
    public IdentityActivation Activate(string environment, long generation, ReadOnlySpan<byte> identitySetJson)
    {
        ArgumentNullException.ThrowIfNull(environment);
        lock (_gate)
        {
            if (_activation?.Identity is { } active
                && string.Equals(active.Environment, environment, StringComparison.Ordinal)
                && active.Generation == generation)
            {
                return new IdentityActivation(IdentityActivationStatus.Unchanged, environment, generation, null);
            }

            var code = Compile(environment, generation, identitySetJson, out var index);
            if (code is not null)
            {
                return new IdentityActivation(IdentityActivationStatus.Rejected, environment, generation, code);
            }

            Volatile.Write(ref _activation, new Activation(index!, new IdentitySetIdentity(environment, generation)));
            return new IdentityActivation(IdentityActivationStatus.Applied, environment, generation, null);
        }
    }

    // Okuyucu ve dizinin hata metinleri ret koduna indirgenir: metinler sabittir ama koda yalnız sınıf taşınır.
    private static string? Compile(string environment, long generation, ReadOnlySpan<byte> json, out IdentityIndex? index)
    {
        index = null;
        if (json.Length > SyncProtocol.MaxIdentitySetBytes)
        {
            return IdentitySetRejectCodes.TooLarge;
        }

        if (!IdentitySetSerializer.TryRead(json, out var set, out _) || !IdentityIndex.TryCreate(set, out index, out _))
        {
            return IdentitySetRejectCodes.Invalid;
        }

        return string.Equals(set.Environment, environment, StringComparison.Ordinal) && set.Generation == generation
            ? null
            : IdentitySetRejectCodes.Mismatch;
    }

    private sealed record Activation(IdentityIndex Index, IdentitySetIdentity Identity);
}
