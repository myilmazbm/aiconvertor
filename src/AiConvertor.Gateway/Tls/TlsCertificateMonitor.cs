using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AiConvertor.Core.Security;
using AiConvertor.Gateway.Snapshots;
using Microsoft.Extensions.Logging;

namespace AiConvertor.Gateway.Tls;

/// <summary>
/// Ortamın TLS sertifikalarının süre izleyicisi (FR-17.4, K-031 (g)). Her etkinleştirmede ve 24 saatte bir her
/// keystore zincirinin (yaprak ve ara sertifikalar) ve her truststore'un sertifikalarının aşaması
/// (<see cref="CertificateExpiry"/>) hesaplanır; her (SHA-256, aşama) çifti için bir kez log yazılır. (tür, ad) başına
/// kalan gün göstergesi yayımlanır: değer o keystore zincirinin ya da o truststore'un en erken biten sertifikasının
/// kalan günüdür. Konu, PEM ve anahtar loga yazılmaz.
/// </summary>
internal sealed partial class TlsCertificateMonitor : ISnapshotObserver, IDisposable
{
    /// <summary>Periyodik denetimin dönemi.</summary>
    internal static readonly TimeSpan CheckInterval = TimeSpan.FromHours(24);

    internal const string KeystoreKind = "keystore";
    internal const string TruststoreKind = "truststore";

    private readonly TimeProvider _time;
    private readonly ILogger<TlsCertificateMonitor> _logger;
    private readonly ITimer _timer;

    // Denetim (takas ya da zamanlayıcı) ve log kümesi bu kilitle sıralanır.
    private readonly Lock _lock = new();
    private readonly HashSet<(string Sha256, CertificateExpiryStage Stage)> _logged = [];
    private Entry[] _entries = [];

    // Göstergenin okuduğu gruplar; takasta tek referansla değiştirilir.
    private Group[] _groups = [];
    private bool _disposed;

    public TlsCertificateMonitor(TimeProvider time, ILogger<TlsCertificateMonitor> logger,
        GatewayMetrics? metrics = null)
    {
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(logger);
        _time = time;
        _logger = logger;
        metrics?.CreateCertificateDaysRemaining(Observe);

        // Tekil, ilk çözüldüğü isteğin yürütme bağlamında kurulabilir; zamanlayıcı o bağlamı süreç boyunca tutmasın.
        var restoreFlow = !ExecutionContext.IsFlowSuppressed();
        if (restoreFlow)
        {
            ExecutionContext.SuppressFlow();
        }

        try
        {
            _timer = time.CreateTimer(static state => ((TlsCertificateMonitor)state!).Check(), this, CheckInterval,
                CheckInterval);
        }
        finally
        {
            if (restoreFlow)
            {
                ExecutionContext.RestoreFlow();
            }
        }
    }

    /// <summary>
    /// Etkin snapshot'ın sertifikalarını izlemeye alır ve hemen denetler. Etkin snapshot'ta olmayan sertifikaların log
    /// kayıtları silinir; aynı sertifikayı taşıyan yeni revizyon logu yinelemez.
    /// </summary>
    public void OnSwapped(CompiledSnapshot current)
    {
        ArgumentNullException.ThrowIfNull(current);
        // Keystore zincirinin bütün sertifikaları sayılır (K-031 (g) notu): yapraktan önce biten ara sertifika da uyarı
        // ve gösterge üretir.
        var entries = new List<Entry>();
        foreach (var (name, chain) in current.KeystoreChains)
        {
            foreach (var certificate in chain.Certificates)
            {
                entries.Add(Read(KeystoreKind, name, certificate));
            }
        }

        foreach (var (name, bundle) in current.Truststores)
        {
            foreach (var certificate in bundle.Certificates)
            {
                entries.Add(Read(TruststoreKind, name, certificate));
            }
        }

        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            _entries = [.. entries];
            var live = new HashSet<string>(entries.Select(entry => entry.Sha256), StringComparer.Ordinal);
            _logged.RemoveWhere(logged => !live.Contains(logged.Sha256));
            Volatile.Write(ref _groups, Groups(entries));
            Evaluate();
        }
    }

    public void Dispose()
    {
        lock (_lock)
        {
            _disposed = true;
            _entries = [];
            Volatile.Write(ref _groups, []);
        }

        _timer.Dispose();
    }

    private static Entry Read(string kind, string name, ReadOnlyMemory<byte> der)
    {
        using var certificate = X509CertificateLoader.LoadCertificate(der.Span);
        var sha256 = Convert.ToHexStringLower(SHA256.HashData(der.Span));
        return new Entry(kind, name, sha256, CertificateExpiry.NotAfterUtc(certificate));
    }

    // (tür, ad) başına en erken bitiş; sıra snapshot'taki sıradır (keystore'lar, sonra truststore'lar).
    private static Group[] Groups(List<Entry> entries)
    {
        var groups = new List<Group>();
        foreach (var entry in entries)
        {
            var index = groups.FindIndex(group => string.Equals(group.Kind, entry.Kind, StringComparison.Ordinal)
                && string.Equals(group.Name, entry.Name, StringComparison.Ordinal));
            if (index < 0)
            {
                groups.Add(new Group(entry.Kind, entry.Name, entry.NotAfter));
            }
            else if (entry.NotAfter < groups[index].NotAfter)
            {
                groups[index] = groups[index] with { NotAfter = entry.NotAfter };
            }
        }

        return [.. groups];
    }

    private static string StageName(CertificateExpiryStage stage) => stage switch
    {
        CertificateExpiryStage.Days30 => "Days30",
        CertificateExpiryStage.Days14 => "Days14",
        CertificateExpiryStage.Days7 => "Days7",
        CertificateExpiryStage.Expired => "Expired",
        _ => "None",
    };

    private void Check()
    {
        lock (_lock)
        {
            if (!_disposed)
            {
                Evaluate();
            }
        }
    }

    // Kilit tutulurken çağrılır.
    private void Evaluate()
    {
        var now = _time.GetUtcNow();
        foreach (var entry in _entries)
        {
            var stage = CertificateExpiry.Stage(entry.NotAfter, now);
            if (stage == CertificateExpiryStage.None || !_logged.Add((entry.Sha256, stage)))
            {
                continue;
            }

            var remaining = CertificateExpiry.RemainingDays(entry.NotAfter, now);
            var prefix = entry.Sha256[..16];
            if (stage == CertificateExpiryStage.Expired)
            {
                LogExpired(_logger, entry.Kind, entry.Name, remaining, StageName(stage), prefix);
            }
            else
            {
                LogExpiring(_logger, entry.Kind, entry.Name, remaining, StageName(stage), prefix);
            }
        }
    }

    private IEnumerable<Measurement<int>> Observe()
    {
        var groups = Volatile.Read(ref _groups);
        if (groups.Length == 0)
        {
            return [];
        }

        var now = _time.GetUtcNow();
        var measurements = new Measurement<int>[groups.Length];
        for (var i = 0; i < groups.Length; i++)
        {
            var group = groups[i];
            measurements[i] = new Measurement<int>(CertificateExpiry.RemainingDays(group.NotAfter, now),
                new KeyValuePair<string, object?>(GatewayMetrics.KindTag, group.Kind),
                new KeyValuePair<string, object?>(GatewayMetrics.NameTag, group.Name));
        }

        return measurements;
    }

    [LoggerMessage(EventId = 1, EventName = "TlsCertificateExpiring", Level = LogLevel.Warning,
        Message = "TLS {Kind} {Name} has a certificate that expires in {RemainingDays} day(s) ({Stage}, SHA-256 "
            + "{Sha256Prefix}).")]
    private static partial void LogExpiring(ILogger logger, string kind, string name, int remainingDays, string stage,
        string sha256Prefix);

    [LoggerMessage(EventId = 2, EventName = "TlsCertificateExpired", Level = LogLevel.Error,
        Message = "TLS {Kind} {Name} has an expired certificate ({RemainingDays} day(s), {Stage}, SHA-256 "
            + "{Sha256Prefix}).")]
    private static partial void LogExpired(ILogger logger, string kind, string name, int remainingDays, string stage,
        string sha256Prefix);

    private sealed record Entry(string Kind, string Name, string Sha256, DateTimeOffset NotAfter);

    private sealed record Group(string Kind, string Name, DateTimeOffset NotAfter);
}
