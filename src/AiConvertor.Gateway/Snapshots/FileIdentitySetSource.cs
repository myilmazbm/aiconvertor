using System.Security.Cryptography;
using AiConvertor.Core.Security;
using AiConvertor.Core.Sync;
using AiConvertor.Gateway.Testing;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AiConvertor.Gateway.Snapshots;

/// <summary>
/// Bağımsız gateway'in yerel kimlik kümesi kaynağı (docs/kimlik.md "Bağımsız gateway"): işletmecinin verdiği kimlik
/// kümesi dosyasını başlangıçta ve her yoklama aralığında okur, doğrular ve <see cref="IIdentityActivator"/> ile
/// etkinleştirir. Etkin küme yalnız etkinleştirme <see cref="IdentityActivationStatus.Applied"/> dönünce değişir; dosya
/// retleri etkin kümeyi bozmaz (MR-12).
/// </summary>
/// <remarks>
/// Sıra: dosya yoksa etkin küme sürer; 16 MiB'ı aşan dosya okunmaz; Unix'te grup ya da diğerlerine açık dosya reddedilir
/// (K-031 (b), (l); Windows'ta denetim yoktur); içerik özeti ve etkin snapshot ortamı son denemeyle aynıysa deneme
/// atlanır. Sonra kök alanlar okunur (<see cref="IdentitySetRules.TryReadHeader"/>), ortam etkin snapshot'ınkiyle
/// karşılaştırılır ve nesil kuralı uygulanır: etkin kümeyle aynı ortamda düşük nesil ve aynı nesille değişen içerik
/// reddedilir. Durum bellektedir; süreç yeniden başlayınca ilk geçerli dosya hangi nesilde olursa olsun etkinleşir. Ret
/// kodları yalnız logdadır ve log içeriği yazmaz. İçerik etkin imza anahtarını taşır: okumanın ara tamponları
/// atılırken, okunan içerik ise değerlendirmeden sonra bellekte sıfırlanır.
/// </remarks>
internal sealed partial class FileIdentitySetSource : BackgroundService
{
    /// <summary>Dosya Unix'te yalnız sahibine açık değil: grup ya da diğerlerine açık ya da (Linux) sahibi başka.</summary>
    internal const string FilePermissionsCode = "identity_set_file_permissions";

    /// <summary>Dosya okunamadı.</summary>
    internal const string UnreadableCode = "identity_set_unreadable";

    /// <summary>Nesil etkin kümenin neslinden küçük.</summary>
    internal const string GenerationStaleCode = "identity_set_generation_stale";

    /// <summary>Nesil etkin kümeninkiyle aynı, içerik farklı.</summary>
    internal const string GenerationUnchangedCode = "identity_set_generation_unchanged";

    private readonly FileInfo _file;
    private readonly string _path;
    private readonly IIdentityActivator _activator;
    private readonly SnapshotHolder _holder;
    private readonly ILogger<FileIdentitySetSource> _logger;
    private readonly PeriodicTimer _timer;

    // Yoklama döngüsü ile dışarıdan yapılan çağrı aynı durumu değiştirmesin diye yüklemeler sıralanır.
    private readonly SemaphoreSlim _gate = new(1, 1);

    // Aşağıdaki alanlar yalnız _gate tutulurken yazılır.
    private Attempt? _last;
    private byte[]? _appliedHash;
    private IdentitySetLoadResult? _previous;
    private (long Length, DateTime LastWriteUtc)? _tooLargeLogged;

    private long _attempts;
    private TaskCompletionSource _changed = NewSignal();

    public FileIdentitySetSource(
        string path,
        TimeSpan pollInterval,
        IIdentityActivator activator,
        SnapshotHolder holder,
        TimeProvider timeProvider,
        ILogger<FileIdentitySetSource> logger,
        IdentitySetSourceTestHook? testHook = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentNullException.ThrowIfNull(activator);
        ArgumentNullException.ThrowIfNull(holder);
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentNullException.ThrowIfNull(logger);

        // Başka kaynağa bağlı kanca zamanlayıcı kurulmadan reddedilir: başarısız kurulum zamanlayıcı bırakmaz
        // (T-M9-01 (3)).
        testHook?.EnsureNotAttached();

        _file = new FileInfo(path);
        _path = path;
        _activator = activator;
        _holder = holder;
        _logger = logger;

        // Zamanlayıcı kurucuda kurulur: ilk tik anı servis başlatılmadan sabitlenir (FileSnapshotSource emsali).
        _timer = new PeriodicTimer(pollInterval, timeProvider);

        // Bağlama en sondadır: kanca yalnız tam kurulmuş kaynağa yönlenir. Kancasız kurulumda iş yoktur. Ön denetimle
        // bağlama arasında başka kaynak bağlanırsa kurulan zamanlayıcı bırakılır.
        try
        {
            testHook?.Attach(this);
        }
        catch
        {
            _timer.Dispose();
            throw;
        }
    }

    /// <summary>Tamamlanan yükleme denemelerinin sayısı; iptal edilen denemeler sayılmaz.</summary>
    internal long AttemptCount => Interlocked.Read(ref _attempts);

    /// <summary>
    /// Dosyayı bir kez değerlendirir. İptal ve etkinleştiricinin sözleşme dışı istisnası dışında istisna fırlatmaz;
    /// iptal edilen deneme sayılmaz.
    /// </summary>
    public async Task<IdentitySetLoadResult> ReloadAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var result = await LoadAsync(cancellationToken).ConfigureAwait(false);
            _previous = result;
            Interlocked.Increment(ref _attempts);
            Interlocked.Exchange(ref _changed, NewSignal()).TrySetResult();
            return result;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary><see cref="AttemptCount"/> en az <paramref name="count"/> olunca tamamlanır.</summary>
    internal async Task WaitForAttemptCountAsync(long count, CancellationToken cancellationToken)
    {
        while (true)
        {
            // Sinyal koşuldan önce alınır: denetimden sonra biten deneme bu sinyali tamamlar ve kaçırılmaz.
            var signal = Volatile.Read(ref _changed);
            if (AttemptCount >= count)
            {
                return;
            }

            await signal.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Denemeleri sıralayan kilidi alır (<see cref="IdentitySetSourceTestHook.HoldAsync"/>): dönen nesne dispose edilene
    /// dek hiçbir deneme dosyayı okumaz ve süren deneme yoktur.
    /// </summary>
    internal async Task<IDisposable> HoldAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        return new GateHold(_gate);
    }

    public override void Dispose()
    {
        _timer.Dispose();
        base.Dispose();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // İlk deneme snapshot kaynağının ilk denemesini bekler: başlangıçta geçerli snapshot varsa küme ilk yoklamada
        // etkinleşir ve ortam karşılaştırması o snapshot'a göre yapılır.
        if (_holder.Current is null)
        {
            await _holder.WaitForReloadCountAsync(1, stoppingToken).ConfigureAwait(false);
        }

        await ReloadAndLogAsync(stoppingToken).ConfigureAwait(false);
        while (await _timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
        {
            await ReloadAndLogAsync(stoppingToken).ConfigureAwait(false);
        }
    }

    private static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    // Windows'ta denetim yoktur (K-031 (l)).
    private static bool IsOwnerOnly(FileStream stream) =>
        OperatingSystem.IsWindows() || OwnerOnlyFile.IsOwnerOnly(stream.SafeFileHandle);

    private async Task ReloadAndLogAsync(CancellationToken stoppingToken)
    {
        try
        {
            await ReloadAsync(stoppingToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Etkinleştiricinin sözleşmesi bozulsa da yoklama tek bir hatayla durmaz.
            LogReloadFailed(_logger, _path, ex);
        }
    }

    private async Task<IdentitySetLoadResult> LoadAsync(CancellationToken cancellationToken)
    {
        // Ortam denemenin başında bir kez okunur: karar ve atlama anahtarı aynı snapshot'a göredir.
        var snapshotEnvironment = _holder.Current?.EnvironmentName;
        byte[]? content;
        byte[] hash;
        bool ownerOnly;
        long tooLargeLength = 0;
        try
        {
            _file.Refresh();
            if (!_file.Exists)
            {
                return OnMissing();
            }

            if (_file.Length > SyncProtocol.MaxIdentitySetBytes)
            {
                return OnTooLarge(_file.Length, _file.LastWriteTimeUtc);
            }

            // Değişmeyen dosya büyük tampon ayrılmadan geçer; izinsiz dosyanın içeriği belleğe alınmaz.
            var stream = OpenRead();
            await using (stream.ConfigureAwait(false))
            {
                ownerOnly = IsOwnerOnly(stream);
                hash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
            }

            if (Precheck(hash, ownerOnly, snapshotEnvironment) is { } known)
            {
                return known;
            }

            // Mod, içeriğin okunduğu tanıtıcıdan yeniden alınır: dosya iki okuma arasında değişmiş olabilir.
            var contentStream = OpenRead();
            await using (contentStream.ConfigureAwait(false))
            {
                ownerOnly = IsOwnerOnly(contentStream);
                content = await FileSnapshotSource
                    .ReadBoundedAsync(contentStream, SyncProtocol.MaxIdentitySetBytes, cancellationToken,
                        clearDiscarded: true)
                    .ConfigureAwait(false);
                if (content is null)
                {
                    tooLargeLength = contentStream.Length;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return OnUnreadable(ex);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Sözleşme gereği istisna taşınmaz; dosya sonraki denemede yeniden okunur.
            LogReloadFailed(_logger, _path, ex);
            return IdentitySetLoadResult.Rejected(UnreadableCode, generation: null);
        }

        if (content is null)
        {
            // Dosya boyut denetiminden sonra büyümüş; sınır okunan içerik için de geçerlidir.
            return OnTooLarge(tooLargeLength, _file.LastWriteTimeUtc);
        }

        try
        {
            // Karar okunan baytların özetiyle verilir.
            hash = SHA256.HashData(content);
            return Precheck(hash, ownerOnly, snapshotEnvironment) ?? Evaluate(content, hash, snapshotEnvironment);
        }
        finally
        {
            // İçerik etkin imza anahtarını taşır; değerlendirmeden sonra bellekte sıfırlanır. Okumada atılan ara
            // tamponları ReadBoundedAsync sıfırlar.
            CryptographicOperations.ZeroMemory(content);
        }
    }

    // Son denemeyle aynı (içerik, ortam, izin) atlanır; izinsiz dosya içeriği okunmadan reddedilir. Aksi null.
    private IdentitySetLoadResult? Precheck(byte[] hash, bool ownerOnly, string? snapshotEnvironment)
    {
        if (_last is { } last && last.Matches(hash, snapshotEnvironment, ownerOnly))
        {
            return IdentitySetLoadResult.Unchanged;
        }

        if (ownerOnly)
        {
            return null;
        }

        _last = new Attempt(hash, snapshotEnvironment, OwnerOnly: false);
        LogInsecurePermissions(_logger, FilePermissionsCode);
        return IdentitySetLoadResult.Rejected(FilePermissionsCode, generation: null);
    }

    private IdentitySetLoadResult Evaluate(byte[] content, byte[] hash, string? snapshotEnvironment)
    {
        _last = new Attempt(hash, snapshotEnvironment, OwnerOnly: true);
        if (!IdentitySetRules.TryReadHeader(content, out var environment, out var generation))
        {
            return Reject(IdentitySetRejectCodes.Invalid, generation: null);
        }

        // Snapshot yoksa ortam eşleşmez; etkin snapshot değişince anahtar değişir ve dosya yeniden değerlendirilir.
        if (!string.Equals(environment, snapshotEnvironment, StringComparison.Ordinal))
        {
            return Reject(IdentitySetRejectCodes.Mismatch, generation);
        }

        // Nesil monotondur (K-031 (b) notu): düşük nesil silinmiş bir anahtarı geri getirebilir; aynı nesille değişen
        // içerik sessizce yok sayılmaz.
        if (_activator.Active is { } active && string.Equals(active.Environment, environment, StringComparison.Ordinal))
        {
            if (generation < active.Generation)
            {
                return Reject(GenerationStaleCode, generation);
            }

            if (generation == active.Generation)
            {
                return _appliedHash is not null && hash.AsSpan().SequenceEqual(_appliedHash)
                    ? IdentitySetLoadResult.Unchanged
                    : Reject(GenerationUnchangedCode, generation);
            }
        }

        var activation = _activator.Activate(environment, generation, content);
        switch (activation.Status)
        {
            case IdentityActivationStatus.Applied:
                _appliedHash = hash;
                LogApplied(_logger, generation, environment, _path);
                return new IdentitySetLoadResult(IdentitySetLoadStatus.Applied, null, generation);
            case IdentityActivationStatus.Unchanged:
                return IdentitySetLoadResult.Unchanged;
            default:
                return Reject(activation.Code ?? IdentitySetRejectCodes.Invalid, generation);
        }
    }

    private IdentitySetLoadResult Reject(string code, long? generation)
    {
        if (generation is { } value)
        {
            LogRejectedGeneration(_logger, _path, value, code);
        }
        else
        {
            LogRejected(_logger, _path, code);
        }

        return IdentitySetLoadResult.Rejected(code, generation);
    }

    private IdentitySetLoadResult OnMissing()
    {
        if (_previous?.Status != IdentitySetLoadStatus.Missing)
        {
            LogMissing(_logger, _path);
        }

        return IdentitySetLoadResult.Missing;
    }

    private IdentitySetLoadResult OnTooLarge(long length, DateTime lastWriteUtc)
    {
        // Aynı dosya her yoklamada yeniden reddedilir; log yalnız dosya değişince yazılır.
        var key = (length, lastWriteUtc);
        if (_tooLargeLogged != key)
        {
            _tooLargeLogged = key;
            LogTooLarge(_logger, _path, length, SyncProtocol.MaxIdentitySetBytes, IdentitySetRejectCodes.TooLarge);
        }

        return IdentitySetLoadResult.Rejected(IdentitySetRejectCodes.TooLarge, generation: null);
    }

    private IdentitySetLoadResult OnUnreadable(Exception ex)
    {
        // Kilitli ya da erişilemeyen dosya her yoklamada aynı uyarıyı yazmasın.
        if (_previous is not { Status: IdentitySetLoadStatus.Rejected, Code: UnreadableCode })
        {
            LogUnreadable(_logger, _path, UnreadableCode, ex);
        }

        return IdentitySetLoadResult.Rejected(UnreadableCode, generation: null);
    }

    // Paylaşım kipi dosyayı yazan ya da değiştiren araçları engellemez; okurken değişen içerik özetle yakalanır.
    // FileStream'in iç tamponu kapalıdır (BufferSize = 1): içerik etkin imza anahtarını taşır ve iç tampon dispose'ta
    // sıfırlanmazdı. Okumalar doğrudan çağıranın dizilerine yapılır; onları okuyan sıfırlar.
    private FileStream OpenRead() => new(_path, new FileStreamOptions
    {
        Mode = FileMode.Open,
        Access = FileAccess.Read,
        Share = FileShare.ReadWrite | FileShare.Delete,
        Options = FileOptions.Asynchronous | FileOptions.SequentialScan,
        BufferSize = 1,
    });

    [LoggerMessage(Level = LogLevel.Information,
        Message = "Identity set generation {Generation} for environment {Environment} applied from {Path}.")]
    private static partial void LogApplied(ILogger logger, long generation, string environment, string path);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Identity set file {Path} with generation {Generation} was "
        + "rejected: {Code}. The active identity set is kept.")]
    private static partial void LogRejectedGeneration(ILogger logger, string path, long generation, string code);

    [LoggerMessage(Level = LogLevel.Warning,
        Message = "Identity set file {Path} was rejected: {Code}. The active identity set is kept.")]
    private static partial void LogRejected(ILogger logger, string path, string code);

    [LoggerMessage(Level = LogLevel.Warning,
        Message = "Identity set file {Path} was not found. The active identity set is kept.")]
    private static partial void LogMissing(ILogger logger, string path);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Identity set file {Path} is {Length} bytes, above the {Limit}-byte "
        + "limit; it was not read: {Code}. The active identity set is kept.")]
    private static partial void LogTooLarge(ILogger logger, string path, long length, long limit, string code);

    [LoggerMessage(Level = LogLevel.Warning,
        Message = "Identity set file {Path} could not be read: {Code}. The active identity set is kept.")]
    private static partial void LogUnreadable(ILogger logger, string path, string code, Exception exception);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Identity set file was not loaded: {Code}; it must be accessible "
        + "only by its owner (chmod 600) and owned by the service user or root.")]
    private static partial void LogInsecurePermissions(ILogger logger, string code);

    [LoggerMessage(Level = LogLevel.Error, Message = "Identity set reload from {Path} failed unexpectedly.")]
    private static partial void LogReloadFailed(ILogger logger, string path, Exception exception);

    // Son değerlendirilen dosyanın kimliği: içerik özeti, o andaki snapshot ortamı ve izin durumu.
    private sealed record Attempt(byte[] Hash, string? SnapshotEnvironment, bool OwnerOnly)
    {
        public bool Matches(byte[] hash, string? snapshotEnvironment, bool ownerOnly) =>
            ownerOnly == OwnerOnly
            && string.Equals(snapshotEnvironment, SnapshotEnvironment, StringComparison.Ordinal)
            && hash.AsSpan().SequenceEqual(Hash);
    }

    // Test kancasının tuttuğu kilit; ikinci dispose kilidi ikinci kez bırakmaz.
    private sealed class GateHold(SemaphoreSlim gate) : IDisposable
    {
        private int _released;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0)
            {
                gate.Release();
            }
        }
    }
}

/// <summary>Bir kimlik kümesi dosyası denemesinin sonucu.</summary>
internal enum IdentitySetLoadStatus
{
    /// <summary>Küme etkinleşti.</summary>
    Applied,

    /// <summary>Dosya son denemeyle aynı ya da etkin kümeyle aynı; hiçbir şey değişmedi.</summary>
    Unchanged,

    /// <summary>Dosya reddedildi; etkin küme değişmedi.</summary>
    Rejected,

    /// <summary>Dosya yok; etkin küme (varsa) sürer.</summary>
    Missing,
}

/// <summary>
/// Deneme sonucu. <see cref="Code"/> yalnız <see cref="IdentitySetLoadStatus.Rejected"/>'ta doludur;
/// <see cref="Generation"/> dosyanın okunabilen neslidir.
/// </summary>
internal sealed record IdentitySetLoadResult(IdentitySetLoadStatus Status, string? Code, long? Generation)
{
    public static IdentitySetLoadResult Unchanged { get; } = new(IdentitySetLoadStatus.Unchanged, null, null);

    public static IdentitySetLoadResult Missing { get; } = new(IdentitySetLoadStatus.Missing, null, null);

    public static IdentitySetLoadResult Rejected(string code, long? generation) =>
        new(IdentitySetLoadStatus.Rejected, code, generation);
}
