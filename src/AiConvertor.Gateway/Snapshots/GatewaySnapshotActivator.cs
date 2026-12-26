using System.Diagnostics.CodeAnalysis;
using System.Text;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Sync;
using AiConvertor.Gateway.Policies;
using AiConvertor.Gateway.Tls;
using AiConvertor.Gateway.Upstreams;
using Microsoft.Extensions.Logging;

namespace AiConvertor.Gateway.Snapshots;

/// <summary>
/// Gateway'in etkinleştirme portu (<see cref="ISnapshotActivator"/>, MR-14): snapshot'ı DI'daki politika ve hedef
/// durumu kayıtlarıyla derler ve <see cref="SnapshotHolder"/>'da tek bir referans değişimiyle etkinleştirir. Kaynak ne
/// olursa olsun (Agent ya da dosya) takasta sağlık, pasif dışlama, devre, retry bütçesi ve bulkhead durumu korunur.
/// Bütün etkinleştirmeler tek bir kilitle sıralanır; her denemenin sonucu <see cref="SnapshotHolder.ReportReload"/> ile
/// bildirilir. Sunucu TLS bağlamı derlemede, takastan önce <see cref="ServerTlsIdentity"/> ile kurulur; kurulamazsa
/// revizyon reddedilir ve önceki revizyon ile bağlamı sürer (K-031 (e)). Upstream istemci kimlikleri
/// (<see cref="UpstreamClientIdentities"/>) için kural aynıdır.
/// </summary>
internal sealed partial class GatewaySnapshotActivator : ISnapshotActivator
{
    // Binlerce hatalı alan tek bir dev log satırı üretmesin.
    private const int MaxLoggedErrors = 20;

    private const string CompileFailedMessage = "The validated snapshot could not be compiled.";

    private readonly SnapshotHolder _holder;
    private readonly PolicyRegistry _policies;
    private readonly UpstreamStateRegistry? _upstreamStates;
    private readonly ServerTlsIdentity? _serverTls;
    private readonly UpstreamClientIdentities? _clientIdentities;
    private readonly ILogger<GatewaySnapshotActivator> _logger;

    // Eşitlik kararı, derleme, takas ve bildirim arasına başka bir etkinleştirme girmez; dosya kaynağı da aynı kilidi
    // kullanır. Etkinleştirme seyrektir; istek yolu bu kilide dokunmaz.
    private readonly Lock _lock = new();

    /// <summary>
    /// <paramref name="upstreamStates"/> null ise her derleme yalıtılmış bir kayıt kullanır ve durum takası atlatmaz;
    /// bu yalnız testler ve kayıtsız dosya kaynağı içindir. <paramref name="serverTls"/> null ise
    /// <c>server_certificate</c>, <paramref name="clientIdentities"/> null ise <c>client_certificate</c> taşıyan snapshot
    /// <c>snapshot_compile_failed</c> ile reddedilir; DI ve dosya kaynağı tekilleri verir.
    /// </summary>
    internal GatewaySnapshotActivator(SnapshotHolder holder, PolicyRegistry policies,
        UpstreamStateRegistry? upstreamStates, ILogger<GatewaySnapshotActivator> logger,
        ServerTlsIdentity? serverTls = null, UpstreamClientIdentities? clientIdentities = null)
    {
        ArgumentNullException.ThrowIfNull(holder);
        ArgumentNullException.ThrowIfNull(policies);
        ArgumentNullException.ThrowIfNull(logger);
        _holder = holder;
        _policies = policies;
        _upstreamStates = upstreamStates;
        _serverTls = serverTls;
        _clientIdentities = clientIdentities;
        _logger = logger;
    }

    /// <summary>
    /// Etkin (ortam, revizyon) çifti (5M-3). <see cref="SnapshotHolder.Current"/> bir kez okunur; araya giren bir takas
    /// yırtık bir çift üretemez. Çift derlemede kurulur (<see cref="CompiledSnapshot.Identity"/>): okuma ayırma yapmaz ve
    /// aynı etkin snapshot için aynı örneği döner.
    /// </summary>
    public SnapshotIdentity? Active => _holder.Current?.Identity;

    /// <summary>
    /// Etkin (ortam, revizyon) çifti snapshot'ınkiyle ordinal olarak aynıysa derlemeden Unchanged döner. Farklı her
    /// çift, daha küçük revizyon da, uygulanır: kaynak kontrol düzlemidir ve sıralama kararını Agent verir.
    /// </summary>
    public SnapshotActivation Activate(ConfigSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        // Kodla kurulan snapshot'ta zorunlu ortam null olabilir; sözleşme gereği istisna değil ret döner.
        var environment = snapshot.Environment?.Name ?? string.Empty;
        var revision = snapshot.Revision;
        lock (_lock)
        {
            var current = _holder.Current;
            if (current is not null && current.Revision == revision
                && string.Equals(current.EnvironmentName, environment, StringComparison.Ordinal))
            {
                _holder.ReportReload(SnapshotLoadResult.Unchanged);
                return new SnapshotActivation(SnapshotActivationStatus.Unchanged, environment, revision, []);
            }

            bool applied;
            IReadOnlyList<ConfigError> errors;
            try
            {
                applied = CompileAndSwap(snapshot, out _, out errors, out _);
            }
            catch (Exception ex)
            {
                // İstisna nesnesi ve mesajı yazılmaz: mesaj çözülmüş bir değişkeni ya da secret'ı taşıyabilir (MR-11).
                var failed = SnapshotLoadResult.Rejected(ConfigErrorCodes.SnapshotCompileFailed, CompileFailedMessage);
                _holder.ReportReload(failed);
                LogCompileFailed(_logger, revision, environment, ex.GetType().FullName ?? ex.GetType().Name);
                return new SnapshotActivation(SnapshotActivationStatus.Rejected, environment, revision, failed.Errors);
            }

            if (applied)
            {
                _holder.ReportReload(SnapshotLoadResult.Applied(revision));
                LogActivated(_logger, revision, environment);
                return new SnapshotActivation(SnapshotActivationStatus.Applied, environment, revision, []);
            }

            _holder.ReportReload(SnapshotLoadResult.Rejected(errors));
            LogRejected(_logger, revision, environment, errors.Count, DescribeErrors(errors));
            return new SnapshotActivation(SnapshotActivationStatus.Rejected, environment, revision, errors);
        }
    }

    /// <summary>
    /// Eşitlik denetimi yapmadan derler ve başarıda takas eder; log yazmaz ve sonucu bildirmez. Dosya kaynağı bunu
    /// kullanır: Unchanged kararını içerik özetiyle kendisi verir. Derlemenin beklenmeyen istisnası çağırana taşınır.
    /// </summary>
    /// <param name="resolved">
    /// Başarıda etkinleşen snapshot'ın değişkenleri çözülmüş hâli, aksi halde null. Çağıran rota çakışmalarını kilidin
    /// dışında bununla hesaplar ve başvuruyu tutmaz; etkinleştirici ve derlenmiş snapshot da tutmaz.
    /// </param>
    internal bool ActivateCore(ConfigSnapshot snapshot, out long revision, out IReadOnlyList<ConfigError> errors,
        [NotNullWhen(true)] out ConfigSnapshot? resolved)
    {
        lock (_lock)
        {
            return CompileAndSwap(snapshot, out revision, out errors, out resolved);
        }
    }

    /// <summary>Yalnız kodlar ve JSON yolları, en çok 20 hata; alan değerleri loga girmez.</summary>
    internal static string DescribeErrors(IReadOnlyList<ConfigError> errors)
    {
        var builder = new StringBuilder();
        var count = Math.Min(errors.Count, MaxLoggedErrors);
        for (var i = 0; i < count; i++)
        {
            if (i > 0)
            {
                builder.Append("; ");
            }

            builder.Append(errors[i].Code).Append(" at ").Append(errors[i].Path);
        }

        if (errors.Count > count)
        {
            builder.Append("; ...");
        }

        return builder.ToString();
    }

    // Kilit tutulurken çağrılır: etkin snapshot derleme boyunca değişmez. Onun derlenmiş regex örnekleri aynı tam desen
    // metninde yeniden kullanılır (K-020/K-021 eki, M9c planı ONAY-2); örnekler değişmez olduğu için takas atomik kalır.
    private bool CompileAndSwap(ConfigSnapshot snapshot, out long revision, out IReadOnlyList<ConfigError> errors,
        [NotNullWhen(true)] out ConfigSnapshot? resolved)
    {
        if (!CompiledSnapshot.TryCompile(snapshot, _policies, _upstreamStates ?? new UpstreamStateRegistry(),
                _serverTls, out var compiled, out errors, _holder.Current?.RegexPatterns, _clientIdentities,
                out resolved))
        {
            revision = 0;
            return false;
        }

        _holder.Swap(compiled);
        revision = compiled.Revision;
        return true;
    }

    [LoggerMessage(Level = LogLevel.Information,
        Message = "Snapshot revision {Revision} of environment {Environment} activated.")]
    private static partial void LogActivated(ILogger logger, long revision, string environment);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Snapshot revision {Revision} of environment {Environment} "
        + "was rejected with {ErrorCount} error(s): {Errors}")]
    private static partial void LogRejected(ILogger logger, long revision, string environment, int errorCount,
        string errors);

    [LoggerMessage(Level = LogLevel.Error, Message = "Snapshot revision {Revision} of environment {Environment} "
        + "could not be compiled ({ExceptionType}).")]
    private static partial void LogCompileFailed(ILogger logger, long revision, string environment,
        string exceptionType);
}
