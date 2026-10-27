using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using AiConvertor.Core.Security;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Hosting;

/// <summary>
/// HTTPS yönetim dinleyicisinin güncel sertifikası ve kesintisiz yenilemesi (FR-17.4; docs/yonetim-api.md "Dinleyici").
/// Sertifika kurulurken yüklenir (hata <see cref="ControlPlaneConfigurationException"/> olarak fırlar). Ardından her
/// <see cref="PollInterval"/>'de (önceki yoklamanın bitişinden sayılır) sertifika ve anahtar dosyalarının içerik özeti
/// okunur; içerik güncel sertifikanınkinden farklıysa yeni çift <see cref="ManagementCertificate.Load"/> ile doğrulanır
/// ve başarıda takas edilir. Yeni el sıkışmalar <see cref="Current"/>'ı görür; açık bağlantılar eski bağlamla sürer.
/// Süre uyarıları başlangıçta, takasta ve her <see cref="ExpiryCheckInterval"/>'de aşama başına bir kez yazılır.
/// </summary>
/// <remarks>
/// Başarısız yüklemede eski sertifika sürer ve yükleme her yoklamada yeniden denenir; aynı içerik özeti ve neden için
/// bir kez Error yazılır. Emekli sertifika <see cref="TlsCertificates.RetirementDelay"/> sonra dispose edilir: o ana dek
/// başlamış el sıkışmalar bitmiştir. Süreyi Core'un emeklilik listesi (<see cref="RetiredCertificates{T}"/>) ölçer.
/// Kalanlar DI dispose'unda, Kestrel durduktan sonra dispose edilir. Zaman DI'daki <see cref="TimeProvider"/>'dandır.
/// </remarks>
internal sealed partial class ManagementCertificateSource : IDisposable
{
    internal const string DaysRemainingName = "aiconvertor.controlplane.management_certificate.days_remaining";

    /// <summary>Dosyaların yoklama aralığı.</summary>
    internal static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(60);

    /// <summary>Süre uyarısı denetiminin aralığı.</summary>
    internal static readonly TimeSpan ExpiryCheckInterval = TimeSpan.FromHours(24);

    private readonly ManagementCertificateFiles _files;
    private readonly TimeProvider _time;
    private readonly ILogger<ManagementCertificateSource> _logger;
    private readonly Lock _gate = new();
    private readonly RetiredCertificates<ManagementCertificate> _retired;
    private readonly ITimer _timer;
    private ManagementCertificate _current;
    private byte[] _currentDigest;
    private byte[]? _failedDigest;
    private string? _failedReason;
    private CertificateExpiryStage _loggedStage;
    private DateTimeOffset _nextExpiryCheck;
    private bool _disposed;

    /// <summary>Sertifikayı yükler, ilk süre denetimini yapar ve yoklamayı başlatır.</summary>
    /// <exception cref="ControlPlaneConfigurationException">Sertifika yüklenemedi (<see cref="ManagementCertificate.Load"/>).</exception>
    public ManagementCertificateSource(ManagementCertificateFiles files, TimeProvider time, IMeterFactory meterFactory,
        ILogger<ManagementCertificateSource> logger)
    {
        ArgumentNullException.ThrowIfNull(files);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(meterFactory);
        ArgumentNullException.ThrowIfNull(logger);
        _files = files;
        _time = time;
        _retired = new RetiredCertificates<ManagementCertificate>(time, TlsCertificates.RetirementDelay,
            static retired => retired.Dispose());
        _logger = logger;

        // Özet yüklemeden önce okunur: arada değişen dosya ilk yoklamada yeniden yüklenir, değişiklik kaçmaz.
        _currentDigest = TryDigest() ?? [];
        _current = ManagementCertificate.Load(files.CertificateFile, files.KeyFile, time);
        CheckExpiry(time.GetUtcNow());

        meterFactory.Create(ControlPlaneMeter.Name).CreateObservableGauge(DaysRemainingName, ObserveDaysRemaining, "d",
            "Whole days until the management certificate expires; zero or negative after expiry.");

        // Tekil bir isteğin yürütme bağlamında kurulabilir; zamanlayıcı o bağlamı süreç boyunca tutmasın (Gateway düzeni).
        var restoreFlow = !ExecutionContext.IsFlowSuppressed();
        if (restoreFlow)
        {
            ExecutionContext.SuppressFlow();
        }

        try
        {
            // Tek atımlık; her yoklamanın sonunda yeniden kurulur. Yoklamalar örtüşmez ve uyku ya da saat sıçramasından
            // sonra birikmiş yoklamalar art arda çalışmaz.
            _timer = time.CreateTimer(static state => ((ManagementCertificateSource)state!).Poll(), this, PollInterval,
                Timeout.InfiniteTimeSpan);
        }
        finally
        {
            if (restoreFlow)
            {
                ExecutionContext.RestoreFlow();
            }
        }
    }

    /// <summary>Yeni el sıkışmaların sertifikası.</summary>
    public ManagementCertificate Current => Volatile.Read(ref _current);

    /// <summary>Takas edilmiş ama henüz dispose edilmemiş sertifika sayısı.</summary>
    internal int RetiredCount => _retired.Count;

    /// <summary>
    /// Yerel API kanalının pin'i (K-037 (b); docs/mimari.md §7 "Yerel API kanalı"): <paramref name="raw"/> (DER)
    /// <see cref="Current"/>'ın yaprağına ya da emeklilik listesinde olup henüz bırakılmamış bir yaprağa eşitse true.
    /// Takasta eski yaprak önce listeye girer, sonra güncel değişir; bu yüzden sunulan yaprak her an ikisinden birindedir.
    /// Dispose edilmiş kaynak hiçbir yaprağı kabul etmez.
    /// </summary>
    public bool IsServing(ReadOnlySpan<byte> raw)
    {
        if (Volatile.Read(ref _disposed))
        {
            return false;
        }

        if (Current.Certificate.RawDataMemory.Span.SequenceEqual(raw))
        {
            return true;
        }

        // Koşul span yakalayamaz; kopya yalnız güncel yaprak eşleşmeyince, yenilemeden sonraki kısa sürede alınır.
        var copy = raw.ToArray();
        return _retired.Any(retired => retired.Certificate.RawDataMemory.Span.SequenceEqual(copy));
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            // Bayrak kilit altında konur: süren yoklama zamanlayıcıyı bundan sonra yeniden kurmaz.
            _disposed = true;
            _retired.Dispose();
            _current.Dispose();
        }

        _timer.Dispose();
    }

    /// <summary>
    /// Bir yoklama: içerik güncelden farklıysa yüklemeyi dener, zamanı gelmişse süre denetimini yapar ve zamanlayıcıyı
    /// yeniden kurar. Zamanlayıcının geri çağrısıdır; istisna taşımaz.
    /// </summary>
    private void Poll()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            var now = _time.GetUtcNow();
            Reload(now);
            if (now >= _nextExpiryCheck)
            {
                CheckExpiry(now);
            }

            _timer.Change(PollInterval, Timeout.InfiniteTimeSpan);
        }
    }

    private void Reload(DateTimeOffset now)
    {
        // Okunamayan dosya (ör. değiştirilirken) boş özet sayılır. Güncel içeriğe dönülünce hata belleği silinir;
        // sonraki bozuk değişiklik yeniden yazılır.
        var digest = TryDigest() ?? [];
        if (digest.AsSpan().SequenceEqual(_currentDigest))
        {
            _failedDigest = null;
            _failedReason = null;
            return;
        }

        // Farklı içerik her yoklamada yeniden denenir: başarısızlığın nedeni içerikte olmayabilir (Unix'te anahtar
        // dosyasının izni, Windows'ta yazıcının henüz kapatmadığı tanıtıcı, geçerliliğin başlamamış olması). Düzeltme
        // içeriği değiştirmese de sonraki yoklama yükler.
        ManagementCertificate loaded;
        try
        {
            loaded = ManagementCertificate.Load(_files.CertificateFile, _files.KeyFile, _time);
        }
        catch (Exception ex)
        {
            // Load'un istisnaları sabit mesajlıdır; beklenmeyen istisnanın mesajı yazılmaz (yol ya da içerik taşıyabilir).
            // Error yalnız yeni bir içerik ya da neden için yazılır; aynı başarısızlığın tekrarı log üretmez.
            var reason = ex is ControlPlaneConfigurationException ? ex.Message : ex.GetType().FullName;
            if (_failedDigest is null || !digest.AsSpan().SequenceEqual(_failedDigest)
                || !string.Equals(reason, _failedReason, StringComparison.Ordinal))
            {
                _failedDigest = digest;
                _failedReason = reason;
                LogReloadFailed(_logger, reason);
            }

            return;
        }

        _retired.Retire(_current);
        Volatile.Write(ref _current, loaded);
        _currentDigest = digest;
        _failedDigest = null;
        _failedReason = null;
        _loggedStage = CertificateExpiryStage.None;
        LogReloaded(_logger, CertificateExpiry.RemainingDays(loaded.NotAfter, now));
        CheckExpiry(now);
    }

    // Aşama yalnız ilerlediğinde yazılır; takas aşamayı sıfırlar.
    private void CheckExpiry(DateTimeOffset now)
    {
        _nextExpiryCheck = now + ExpiryCheckInterval;
        var notAfter = _current.NotAfter;
        var stage = CertificateExpiry.Stage(notAfter, now);
        if (stage <= _loggedStage)
        {
            return;
        }

        _loggedStage = stage;
        var remainingDays = CertificateExpiry.RemainingDays(notAfter, now);
        if (stage == CertificateExpiryStage.Expired)
        {
            LogExpired(_logger, remainingDays);
        }
        else
        {
            LogExpiring(_logger, remainingDays, stage);
        }
    }

    private IEnumerable<Measurement<int>> ObserveDaysRemaining()
    {
        if (Volatile.Read(ref _disposed))
        {
            return [];
        }

        return [new Measurement<int>(CertificateExpiry.RemainingDays(Current.NotAfter, _time.GetUtcNow()))];
    }

    // İki dosyanın içerik özeti; okunamazsa null. Anahtar baytları yalnız akıştan özete geçer, tamponda kalmaz.
    // Zamanlayıcının geri çağrısından istisna kaçmamalıdır; okuma hatasının türü önemsizdir, sonucu yükleme raporlar.
    private byte[]? TryDigest()
    {
        try
        {
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            Append(hash, _files.CertificateFile);
            Append(hash, _files.KeyFile);
            return hash.GetHashAndReset();
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static void Append(IncrementalHash hash, string path)
    {
        Span<byte> buffer = stackalloc byte[4096];
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        int read;
        long total = 0;
        while ((read = stream.Read(buffer)) > 0)
        {
            hash.AppendData(buffer[..read]);
            total += read;
        }

        CryptographicOperations.ZeroMemory(buffer);

        // Ayırıcı: içerik iki dosya arasında kaysa da özet değişir.
        Span<byte> length = stackalloc byte[sizeof(long)];
        BitConverter.TryWriteBytes(length, total);
        hash.AppendData(length);
    }

    [LoggerMessage(EventId = 1, EventName = "ManagementCertificateExpiring", Level = LogLevel.Warning,
        Message = "The management certificate expires in {RemainingDays} day(s) ({Stage}); replace the certificate and "
            + "key files, the control plane reloads them.")]
    private static partial void LogExpiring(ILogger logger, int remainingDays, CertificateExpiryStage stage);

    [LoggerMessage(EventId = 2, EventName = "ManagementCertificateExpired", Level = LogLevel.Error,
        Message = "The management certificate has expired ({RemainingDays} day(s)); replace the certificate and key "
            + "files, the control plane reloads them.")]
    private static partial void LogExpired(ILogger logger, int remainingDays);

    [LoggerMessage(EventId = 3, EventName = "ManagementCertificateReloaded", Level = LogLevel.Information,
        Message = "The management certificate files changed; new handshakes use the new certificate, which expires in "
            + "{RemainingDays} day(s).")]
    private static partial void LogReloaded(ILogger logger, int remainingDays);

    [LoggerMessage(EventId = 4, EventName = "ManagementCertificateReloadFailed", Level = LogLevel.Error,
        Message = "The changed management certificate files could not be loaded ({Reason}); the current certificate "
            + "stays in use.")]
    private static partial void LogReloadFailed(ILogger logger, string? reason);
}
