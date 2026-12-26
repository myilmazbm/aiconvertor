using System.Security.Cryptography;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Security;
using AiConvertor.Gateway.Policies;
using AiConvertor.Gateway.Tls;
using AiConvertor.Gateway.Upstreams;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AiConvertor.Gateway.Snapshots;

/// <summary>
/// Bağımsız modda snapshot'ı yerel JSON dosyasından yükler: başlangıçta hemen, sonra her yoklama aralığında (MR-2).
/// Geçersiz ya da okunamayan dosya etkin revizyonu bozmaz (MR-14, MR-12). Derleme ve takas
/// <see cref="GatewaySnapshotActivator"/>'dadır; her denemenin sonucu <see cref="SnapshotHolder.ReportReload"/> ile
/// bildirilir. Keystore ya da secret başvurusu taşıyan (özel anahtarı ya da secret'ı <c>variables</c>'ta düz metin olan),
/// bir proxy'sinde <c>proxy_key</c> (secret'ın <c>s1</c> özeti) bulunan ya da <c>variables</c>'ı dolu dosya Unix'te yalnız
/// sahibine açık olmalıdır; değilse yükleme <c>snapshot_file_permissions</c> ile reddedilir (K-031 (b), (l); K-034 (i)).
/// Windows'ta izin denetimi yapılmaz. Uygulanan içerik rota çakışması taşıyorsa tek Warning yazılır (K-040 (i)): bağımsız
/// modda dağıtım yanıtı yoktur, uyarıyı işletmeci burada görür. Agent yolu bu kaydı yazmaz.
/// </summary>
internal sealed partial class FileSnapshotSource : BackgroundService
{
    /// <summary>
    /// Snapshot dosyasının üst sınırı (16 MiB); daha büyük dosyanın içeriği okunmaz. Kontrol düzlemiyle ortak Core
    /// sabitidir (<see cref="SnapshotSerializer.MaxSnapshotBytes"/>).
    /// </summary>
    internal const long MaxSnapshotBytes = SnapshotSerializer.MaxSnapshotBytes;

    // Boyu bilinmeyen akışın ilk tamponu.
    private const int InitialReadBufferSize = 81920;

    // Kayıt bütün kaybeden proxy'leri sıralamaz: çakışma sayısı zaten tamdır (K-040 (i)).
    private const int MaxLoggedProxyIds = 10;

    private const string TooLargeMessage = "The snapshot file exceeds the 16 MiB limit.";
    private const string UnreadableMessage = "The snapshot file could not be read.";
    private const string CompileFailedMessage = "The validated snapshot could not be compiled.";

    // Ret nedeni grup ya da diğerlerinin izni ya da (Linux) başka bir sahip olabilir; ileti ikisini de anar (T-M9d-01).
    private const string PermissionsMessage = "Snapshot file with private keys or secrets must be accessible only by "
        + "its owner (chmod 600) and owned by the service user or root.";

    private readonly FileInfo _file;
    private readonly string _path;
    private readonly GatewaySnapshotActivator _activator;
    private readonly SnapshotHolder _holder;
    private readonly ILogger<FileSnapshotSource> _logger;
    private readonly PeriodicTimer _timer;

    // Yoklama döngüsü ile dışarıdan yapılan çağrı aynı durumu değiştirmesin diye yüklemeler sıralanır. Bekleme
    // tutamacı kullanılmadığından semaforun bırakılması gerekmez.
    private readonly SemaphoreSlim _gate = new(1, 1);

    // Aşağıdaki alanlar yalnız _gate tutulurken kullanılır.
    private byte[]? _appliedHash;
    private byte[]? _rejectedHash;

    // Son ret dosya izni yüzündense aynı içerik, dosya yalnız sahibine açılınca yeniden değerlendirilir.
    private bool _rejectedForPermissions;
    private SnapshotLoadResult? _previous;
    private (long Length, DateTime LastWriteUtc)? _tooLargeLogged;

    /// <summary>
    /// Kendi etkinleştiricisini kurar. Kayıt verilmezse her derleme yalıtılmış kayıt kullanır; sağlık, dışlama ve devre
    /// durumu takası atlatmaz. Yalnız testler; üretim DI'daki etkinleştiriciyi alan kurucuyu kullanır.
    /// </summary>
    public FileSnapshotSource(
        string path,
        TimeSpan pollInterval,
        SnapshotHolder holder,
        TimeProvider timeProvider,
        ILogger<FileSnapshotSource> logger,
        PolicyRegistry? policies = null,
        UpstreamStateRegistry? upstreamStates = null,
        ServerTlsIdentity? serverTls = null,
        UpstreamClientIdentities? clientIdentities = null)
        : this(path, pollInterval,
            new GatewaySnapshotActivator(holder, policies ?? PolicyRegistry.Empty, upstreamStates,
                NullLogger<GatewaySnapshotActivator>.Instance, serverTls, clientIdentities),
            holder, timeProvider, logger)
    {
    }

    /// <summary>
    /// Derleme ve takası <paramref name="activator"/>'a devreder: dosyadan ve Agent'tan gelen etkinleştirmeler aynı
    /// kilidi ve aynı hedef durumu kaydını paylaşır. <paramref name="holder"/> etkinleştiricinin tutucusudur.
    /// </summary>
    internal FileSnapshotSource(
        string path,
        TimeSpan pollInterval,
        GatewaySnapshotActivator activator,
        SnapshotHolder holder,
        TimeProvider timeProvider,
        ILogger<FileSnapshotSource> logger)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentNullException.ThrowIfNull(activator);
        ArgumentNullException.ThrowIfNull(holder);
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentNullException.ThrowIfNull(logger);

        _file = new FileInfo(path);
        _path = path;
        _activator = activator;
        _holder = holder;
        _logger = logger;

        // Zamanlayıcı kurucuda kurulur: ilk tik anı servis başlatılmadan sabitlenir ve ilk yükleme sürerken gelen
        // tik kaybolmaz, bekletilir.
        _timer = new PeriodicTimer(pollInterval, timeProvider);
    }

    /// <summary>Çakışma hesabı; yalnız testler değiştirir (doğrulanmış snapshot'ta hesap istisna fırlatmaz).</summary>
    internal Func<ConfigSnapshot, RouteConflictResult> ComputeConflicts { get; init; } =
        resolved => RouteConflicts.Compute(resolved, maxItems: 0);

    /// <summary>
    /// Dosyayı bir kez yükler ve sonucu bildirir. İptal dışında istisna fırlatmaz; iptal edilen deneme bildirilmez.
    /// </summary>
    public async Task<SnapshotLoadResult> ReloadAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var result = await LoadAsync(cancellationToken).ConfigureAwait(false);
            _previous = result;
            _holder.ReportReload(result);
            return result;
        }
        finally
        {
            _gate.Release();
        }
    }

    public override void Dispose()
    {
        _timer.Dispose();
        base.Dispose();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // İlk yükleme zamanı beklemez: yeniden başlatılan Worker son revizyonla hemen hazır olur (MR-2).
        await ReloadAndLogAsync(stoppingToken).ConfigureAwait(false);
        while (await _timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
        {
            await ReloadAndLogAsync(stoppingToken).ConfigureAwait(false);
        }
    }

    private async Task ReloadAndLogAsync(CancellationToken stoppingToken)
    {
        try
        {
            await ReloadAsync(stoppingToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // ReloadAsync'in sözleşmesi bozulsa da yoklama tek bir hatayla durmaz.
            LogReloadFailed(_logger, _path, ex);
        }
    }

    /// <summary>
    /// Akıştan en çok <paramref name="maxBytes"/> + 1 bayt okur. Akışta <paramref name="maxBytes"/>'tan fazla veri
    /// varsa null döner; tampon hiçbir zaman <paramref name="maxBytes"/> + 1 baytı aşmaz (G-8). Aranabilir akışın kalan
    /// uzunluğu yalnız ilk tamponu boyutlar: dosya bu ölçümden sonra büyüse de sınır okunan içeriğe uygulanır.
    /// <paramref name="clearDiscarded"/> true ise içerik taşıyan ve atılan her dizi (büyümeden önceki tampon, kısalma
    /// yolundaki özgün tampon, sınır aşımında ve istisnada dolu tampon, yoklama baytı) bırakılmadan önce sıfırlanır.
    /// Dönen dizi sıfırlanmaz; onu çağıran sıfırlar.
    /// </summary>
    internal static async Task<byte[]?> ReadBoundedAsync(Stream stream, long maxBytes, CancellationToken ct,
        bool clearDiscarded = false)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentOutOfRangeException.ThrowIfNegative(maxBytes);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(maxBytes, (long)Array.MaxLength);

        var limit = (int)(maxBytes + 1);
        var hint = stream.CanSeek ? stream.Length - stream.Position : InitialReadBufferSize;
        var buffer = new byte[(int)Math.Clamp(hint, 0, limit)];
        var probe = new byte[1];
        var count = 0;
        try
        {
            while (true)
            {
                if (count == buffer.Length)
                {
                    // Tampon dolu: akış bittiyse içerik tamdır ve kopya gerekmez; bitmediyse sonraki bayt sınırı
                    // aşabilir.
                    if (await stream.ReadAsync(probe, ct).ConfigureAwait(false) == 0)
                    {
                        return buffer;
                    }

                    if (count + 1 == limit)
                    {
                        Discard(buffer, clearDiscarded);
                        Discard(probe, clearDiscarded);
                        return null;
                    }

                    var grown = new byte[(int)Math.Min(limit, Math.Max(2L * count, InitialReadBufferSize))];
                    buffer.AsSpan(0, count).CopyTo(grown);
                    grown[count++] = probe[0];
                    Discard(buffer, clearDiscarded);
                    Discard(probe, clearDiscarded);
                    buffer = grown;
                }

                var read = await stream.ReadAsync(buffer.AsMemory(count), ct).ConfigureAwait(false);
                if (read == 0)
                {
                    // Akış ilk uzunluk ölçümünden kısa çıktı.
                    var content = buffer[..count];
                    Discard(buffer, clearDiscarded);
                    return content;
                }

                count += read;
                if (count == limit)
                {
                    Discard(buffer, clearDiscarded);
                    return null;
                }
            }
        }
        catch
        {
            // G/Ç hatası ya da iptal yarım okunmuş içeriği bellekte bırakmasın.
            Discard(buffer, clearDiscarded);
            Discard(probe, clearDiscarded);
            throw;
        }
    }

    private static void Discard(byte[] array, bool clear)
    {
        if (clear)
        {
            CryptographicOperations.ZeroMemory(array);
        }
    }

    private async Task<SnapshotLoadResult> LoadAsync(CancellationToken cancellationToken)
    {
        byte[]? content;
        long tooLargeLength = 0;
        bool ownerOnly;
        try
        {
            _file.Refresh();
            if (!_file.Exists)
            {
                return OnMissing();
            }

            if (_file.Length > MaxSnapshotBytes)
            {
                return OnTooLarge(_file.Length, _file.LastWriteTimeUtc);
            }

            // Değişmeyen dosya büyük tampon ayrılmadan ve ayrıştırılmadan geçer.
            byte[] streamHash;
            bool streamOwnerOnly;
            var stream = OpenRead();
            await using (stream.ConfigureAwait(false))
            {
                streamOwnerOnly = IsOwnerOnly(stream);
                streamHash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
            }

            if (IsKnown(streamHash, streamOwnerOnly))
            {
                return SnapshotLoadResult.Unchanged;
            }

            // Mod, içeriğin okunduğu tanıtıcıdan alınır: yol üzerinden ikinci bir denetim, okumayla arasında dosyanın
            // değişmesine açık olurdu.
            var contentStream = OpenRead();
            await using (contentStream.ConfigureAwait(false))
            {
                ownerOnly = IsOwnerOnly(contentStream);

                // Ara tamponlar sıfırlanmaz: içerik zaten derlenmiş nesnelerde ve değişkenlerde yaşar.
                content = await ReadBoundedAsync(contentStream, MaxSnapshotBytes, cancellationToken,
                    clearDiscarded: false).ConfigureAwait(false);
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
            return SnapshotLoadResult.Rejected(ConfigErrorCodes.SnapshotUnreadable, UnreadableMessage);
        }

        if (content is null)
        {
            // Dosya boyut denetiminden sonra büyümüş; sınır okunan içerik için de geçerlidir.
            return OnTooLarge(tooLargeLength, _file.LastWriteTimeUtc);
        }

        // Dosya özetle okuma arasında değişmiş olabilir; karar okunan baytların özetiyle verilir.
        var hash = SHA256.HashData(content);
        return IsKnown(hash, ownerOnly) ? SnapshotLoadResult.Unchanged : Apply(content, hash, ownerOnly);
    }

    // Windows'ta denetim yoktur (K-031 (l)).
    private static bool IsOwnerOnly(FileStream stream) =>
        OperatingSystem.IsWindows() || OwnerOnlyFile.IsOwnerOnly(stream.SafeFileHandle);

    // Şekli bozuk secret alanı Collect'e girmez; keystore varlığı ayrıca sayılır, böylece bozuk private_key'li keystore da
    // izin kuralına takılır (doğrulama zaten reddeder). Proxy key'in secret_hash'i hızlı s1 özetidir ve çevrimdışı tahmin
    // denemesine malzeme olur (K-034 (i)); onu taşıyan dosya da kurala girer. variables'ta secret bayrağı yoktur ve
    // değer secret taşıyabilir: dolu variables da kurala girer, boş nesne girmez (6cG-3; K-031 (b) genişletmesi).
    internal static bool CarriesSecrets(ConfigSnapshot snapshot) =>
        snapshot.Variables.Count > 0
        || snapshot.Environment?.Tls is { Keystores.Count: > 0 }
        || SecretReferences.Collect(snapshot).Count > 0
        || snapshot.Proxies.Any(proxy => proxy.ProxyKey is not null);

    private SnapshotLoadResult Apply(byte[] content, byte[] hash, bool ownerOnly)
    {
        bool applied;
        long revision;
        IReadOnlyList<ConfigError> errors;
        ConfigSnapshot? resolved;
        try
        {
            if (SnapshotSerializer.TryDeserialize(content, out var snapshot, out var error))
            {
                // Bağımsız modda anahtar, secret ve değişkenler dosyada düz metindir (K-031 (b) genişletmeleri, 6bG-4,
                // 6cG-3); proxy key özeti de tahmin denemesine malzemedir. Hiçbirini taşımayan dosya kuraldan etkilenmez.
                if (!ownerOnly && CarriesSecrets(snapshot))
                {
                    _rejectedHash = hash;
                    _rejectedForPermissions = true;
                    LogInsecurePermissions(_logger);
                    return SnapshotLoadResult.Rejected(ConfigErrorCodes.SnapshotFilePermissions, PermissionsMessage);
                }

                // Fabrika istisnaları derlemede ConfigError'a çevrilir; aşağıdaki catch'e ulaşmaz ve loglanmaz (MR-11).
                applied = _activator.ActivateCore(snapshot, out revision, out errors, out resolved);
            }
            else
            {
                applied = false;
                revision = 0;
                errors = [error];
                resolved = null;
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Aynı içerik yeniden denense de aynı sonucu verir; özet reddedilmiş sayılır.
            _rejectedHash = hash;
            _rejectedForPermissions = false;
            LogCompileFailed(_logger, _path, ex);
            return SnapshotLoadResult.Rejected(ConfigErrorCodes.SnapshotCompileFailed, CompileFailedMessage);
        }

        if (!applied)
        {
            _rejectedHash = hash;
            _rejectedForPermissions = false;
            LogRejected(_logger, _path, errors.Count, GatewaySnapshotActivator.DescribeErrors(errors));
            return SnapshotLoadResult.Rejected(errors);
        }

        _appliedHash = hash;

        // Uygulanan revizyondan sonra eski reddedilen içeriğe dönülürse yeniden reddedilip görünür olmalıdır;
        // aksi halde LastRejectedCode null kalırken dosya geçersiz olurdu.
        _rejectedHash = null;
        _rejectedForPermissions = false;
        LogApplied(_logger, _path, revision);
        ReportRouteConflicts(resolved!, revision);
        return SnapshotLoadResult.Applied(revision);
    }

    // İçerik uygulandıktan sonra ve etkinleştirme kilidinin dışında çalışır: hesap öteki etkinleştirmeleri bekletmez,
    // hatası da uygulanan revizyonu değiştirmez.
    private void ReportRouteConflicts(ConfigSnapshot resolved, long revision)
    {
        RouteConflictResult conflicts;
        try
        {
            conflicts = ComputeConflicts(resolved);
        }
        catch (Exception ex)
        {
            // İstisna nesnesi ve mesajı yazılmaz: mesaj çözülmüş bir değişkeni taşıyabilir (MR-11).
            LogRouteConflictsFailed(_logger, revision, ex.GetType().FullName ?? ex.GetType().Name);
            return;
        }

        if (conflicts.Total > 0)
        {
            LogRouteConflicts(_logger, revision, conflicts.Total,
                string.Join(", ", conflicts.LosingProxyIds.Take(MaxLoggedProxyIds)));
        }
    }

    private SnapshotLoadResult OnMissing()
    {
        if (_previous?.Status != SnapshotLoadStatus.Missing)
        {
            LogMissing(_logger, _path);
        }

        return SnapshotLoadResult.Missing;
    }

    private SnapshotLoadResult OnTooLarge(long length, DateTime lastWriteUtc)
    {
        // Aynı dosya her yoklamada yeniden reddedilir; log yalnız dosya değişince yazılır.
        var key = (length, lastWriteUtc);
        if (_tooLargeLogged != key)
        {
            _tooLargeLogged = key;
            LogTooLarge(_logger, _path, length, MaxSnapshotBytes);
        }

        return SnapshotLoadResult.Rejected(ConfigErrorCodes.SnapshotTooLarge, TooLargeMessage);
    }

    private SnapshotLoadResult OnUnreadable(Exception ex)
    {
        // Kilitli ya da erişilemeyen dosya her yoklamada aynı uyarıyı yazmasın.
        if (_previous is not { Status: SnapshotLoadStatus.Rejected } previous
            || !string.Equals(previous.Errors[0].Code, ConfigErrorCodes.SnapshotUnreadable, StringComparison.Ordinal))
        {
            LogUnreadable(_logger, _path, ex);
        }

        return SnapshotLoadResult.Rejected(ConfigErrorCodes.SnapshotUnreadable, UnreadableMessage);
    }

    // İzin yüzünden reddedilmiş içerik, dosya hâlâ grup ya da diğerlerine açıkken bilinir; artık açık değilse yeniden
    // değerlendirilir.
    private bool IsKnown(byte[] hash, bool ownerOnly) =>
        (_appliedHash is not null && hash.AsSpan().SequenceEqual(_appliedHash))
        || (_rejectedHash is not null && hash.AsSpan().SequenceEqual(_rejectedHash)
            && !(_rejectedForPermissions && ownerOnly));

    // Paylaşım kipi dosyayı yazan ya da değiştiren araçları engellemez; okurken değişen içerik özetle yakalanır.
    private FileStream OpenRead() => new(_path, new FileStreamOptions
    {
        Mode = FileMode.Open,
        Access = FileAccess.Read,
        Share = FileShare.ReadWrite | FileShare.Delete,
        Options = FileOptions.Asynchronous | FileOptions.SequentialScan,
    });

    [LoggerMessage(Level = LogLevel.Information, Message = "Snapshot revision {Revision} applied from {Path}.")]
    private static partial void LogApplied(ILogger logger, string path, long revision);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Snapshot revision {Revision} has {ConflictCount} route "
        + "conflict(s); losing proxies: {ProxyIds}.")]
    private static partial void LogRouteConflicts(ILogger logger, long revision, int conflictCount, string proxyIds);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Route conflicts of snapshot revision {Revision} could not be "
        + "computed ({ExceptionType}).")]
    private static partial void LogRouteConflictsFailed(ILogger logger, long revision, string exceptionType);

    [LoggerMessage(Level = LogLevel.Warning,
        Message = "Snapshot file {Path} was rejected with {ErrorCount} error(s): {Errors}")]
    private static partial void LogRejected(ILogger logger, string path, int errorCount, string errors);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Snapshot file {Path} was not found.")]
    private static partial void LogMissing(ILogger logger, string path);

    [LoggerMessage(Level = LogLevel.Warning,
        Message = "Snapshot file {Path} is {Length} bytes, above the {Limit}-byte limit; it was not read.")]
    private static partial void LogTooLarge(ILogger logger, string path, long length, long limit);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Snapshot file {Path} could not be read.")]
    private static partial void LogUnreadable(ILogger logger, string path, Exception exception);

    [LoggerMessage(Level = LogLevel.Error, Message = "Snapshot file with private keys or secrets was not loaded; it "
        + "must be accessible only by its owner (chmod 600) and owned by the service user or root.")]
    private static partial void LogInsecurePermissions(ILogger logger);

    [LoggerMessage(Level = LogLevel.Error, Message = "Snapshot file {Path} could not be compiled.")]
    private static partial void LogCompileFailed(ILogger logger, string path, Exception exception);

    [LoggerMessage(Level = LogLevel.Error, Message = "Snapshot reload from {Path} failed unexpectedly.")]
    private static partial void LogReloadFailed(ILogger logger, string path, Exception exception);
}
