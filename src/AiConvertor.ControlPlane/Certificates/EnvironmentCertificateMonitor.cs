using System.Diagnostics.Metrics;
using System.Security.Cryptography.X509Certificates;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Hosting;
using AiConvertor.Core.Security;
using AiConvertor.Storage;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Certificates;

/// <summary>
/// Ortam sertifikalarının merkezi süre uyarısı (FR-17.4, K-031 (g)): başlangıçta ve her <see cref="CheckInterval"/>'de
/// (TimeProvider) her ortamın etkin revizyonu okunur (<see cref="EnvironmentCertificates"/>). Her keystore zincirinin
/// ve truststore paketinin her sertifikası için (ortam, tür, ad, SHA-256, aşama) başına bir kez Warning (30/14/7 gün) ya
/// da Error (süre doldu) yazılır; aynı sertifikayı taşıyan yeni revizyon logu yinelemez. (ortam, tür, ad) başına
/// <see cref="DaysRemainingName"/> göstergesi en erken bitişin kalan gününü verir. Log PEM, konu ve anahtar taşımaz.
/// </summary>
/// <remarks>
/// Etkin revizyonda artık bulunmayan sertifikanın ve silinen ortamın log kayıtları ve göstergesi sonraki denetimde
/// düşer; bellek etkin sertifika sayısıyla sınırlıdır. Bir ortamın okunamaması (ör. çözülemeyen zarf) öteki ortamları
/// durdurmaz: o ortam için yalnız istisna tipini taşıyan bir Error yazılır ve önceki durumu korunur.
/// </remarks>
internal sealed partial class EnvironmentCertificateMonitor : BackgroundService
{
    internal const string DaysRemainingName = "aiconvertor.controlplane.environment_certificate.days_remaining";
    internal const string EnvironmentTag = "environment";
    internal const string KindTag = "kind";
    internal const string NameTag = "name";

    /// <summary>Periyodik denetimin dönemi.</summary>
    internal static readonly TimeSpan CheckInterval = TimeSpan.FromHours(1);

    private readonly IConfigStore _store;
    private readonly EnvironmentCertificates _certificates;
    private readonly TimeProvider _time;
    private readonly ILogger<EnvironmentCertificateMonitor> _logger;

    // Değerlendirme ve log kümesi bu kilitle sıralanır. Denetim üretimde tek döngüde koşar; testler doğrudan çağırır.
    private readonly Lock _lock = new();
    private readonly HashSet<LogKey> _logged = [];

    // Ortam başına son başarılı okuma; okunamayan ortamın önceki durumu buradan korunur.
    private Dictionary<string, EnvironmentState> _states = new(StringComparer.Ordinal);

    // Göstergenin okuduğu gruplar; değerlendirmenin sonunda tek referansla değiştirilir.
    private Group[] _groups = [];
    private int _checks;

    public EnvironmentCertificateMonitor(IConfigStore store, EnvironmentCertificates certificates, TimeProvider time,
        IMeterFactory meterFactory, ILogger<EnvironmentCertificateMonitor> logger)
    {
        ArgumentNullException.ThrowIfNull(meterFactory);
        _store = store;
        _certificates = certificates;
        _time = time;
        _logger = logger;
        meterFactory.Create(ControlPlaneMeter.Name).CreateObservableGauge(DaysRemainingName, Observe, "d",
            "Whole days until the earliest certificate of an environment keystore or truststore expires; zero or "
            + "negative after expiry.");
    }

    /// <summary>Tamamlanan denetim sayısı (testlerin eşitleme noktası).</summary>
    internal int Checks => Volatile.Read(ref _checks);

    /// <summary>
    /// Bütün ortamları bir kez denetler: ortam listesi bir okuma işleminde, her ortamın etkin revizyonu kendi okuma
    /// işleminde okunur. Bir ortamın okuma hatası loglanır ve yutulur; ortam listesi okunamazsa istisna çağırana çıkar.
    /// </summary>
    internal async Task CheckAsync(CancellationToken ct)
    {
        IReadOnlyList<StoredDocument> environments;
        await using (var read = await _store.BeginAsync(StoreAccess.Read, ct))
        {
            environments = await read.ListDocumentsAsync(DocumentKinds.Environment, "", ct);
        }

        var previous = Volatile.Read(ref _states);
        var states = new Dictionary<string, EnvironmentState>(StringComparer.Ordinal);
        foreach (var environment in environments.Select(document => document.Id))
        {
            try
            {
                await using var read = await _store.BeginAsync(StoreAccess.Read, ct);
                states[environment] = Read(environment, await _certificates.ReadAsync(read, environment, ct));
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                // Mesaj içerik ya da secret taşıyabilir; yalnız tip yazılır.
                LogEnvironmentFailed(_logger, environment, ex.GetType().FullName);
                if (previous.TryGetValue(environment, out var kept))
                {
                    states[environment] = kept;
                }
            }
        }

        lock (_lock)
        {
            Evaluate(states, _time.GetUtcNow());
        }

        Interlocked.Increment(ref _checks);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(CheckInterval, _time);
        do
        {
            try
            {
                await CheckAsync(stoppingToken);
            }
            catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
            {
                // Ortam listesi okunamadı; sonraki dönemde yeniden denenir. Kaçan istisna BackgroundService'i ve
                // varsayılan davranışla (StopHost) süreci durdururdu.
                LogCheckFailed(_logger, ex.GetType().FullName);
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    // Keystore zincirinin bütün sertifikaları sayılır (K-031 (g) notu): yapraktan önce biten ara sertifika da uyarır.
    // Grup öğenin en erken bitişidir; sıra envanter sırasıdır.
    private static EnvironmentState Read(string environment, ActiveCertificates active)
    {
        var entries = new List<Entry>();
        var groups = new Group[active.Items.Count];
        for (var i = 0; i < groups.Length; i++)
        {
            var item = active.Items[i];
            var kind = EnvironmentCertificates.KindName(item.Kind);
            groups[i] = new Group(environment, kind, item.Name, item.EarliestNotAfter);
            foreach (var der in item.Certificates)
            {
                using var certificate = X509CertificateLoader.LoadCertificate(der.Span);
                entries.Add(new Entry(environment, kind, item.Name, EnvironmentCertificates.Sha256(der.Span),
                    CertificateExpiry.NotAfterUtc(certificate)));
            }
        }

        return new EnvironmentState([.. entries], groups);
    }

    private static string StageName(CertificateExpiryStage stage) => stage switch
    {
        CertificateExpiryStage.Days30 => "Days30",
        CertificateExpiryStage.Days14 => "Days14",
        CertificateExpiryStage.Days7 => "Days7",
        _ => "Expired",
    };

    // Kilit tutulurken çağrılır.
    private void Evaluate(Dictionary<string, EnvironmentState> states, DateTimeOffset now)
    {
        var live = new HashSet<(string, string, string, string)>();
        var groups = new List<Group>();
        foreach (var environment in states.Keys.Order(StringComparer.Ordinal))
        {
            var state = states[environment];
            groups.AddRange(state.Groups);
            foreach (var entry in state.Entries)
            {
                live.Add((entry.Environment, entry.Kind, entry.Name, entry.Sha256));
                var stage = CertificateExpiry.Stage(entry.NotAfter, now);
                if (stage == CertificateExpiryStage.None
                    || !_logged.Add(new LogKey(entry.Environment, entry.Kind, entry.Name, entry.Sha256, stage)))
                {
                    continue;
                }

                var remaining = CertificateExpiry.RemainingDays(entry.NotAfter, now);
                var prefix = entry.Sha256[..16];
                if (stage == CertificateExpiryStage.Expired)
                {
                    LogExpired(_logger, entry.Environment, entry.Kind, entry.Name, remaining, StageName(stage), prefix);
                }
                else
                {
                    LogExpiring(_logger, entry.Environment, entry.Kind, entry.Name, remaining, StageName(stage), prefix);
                }
            }
        }

        _logged.RemoveWhere(key => !live.Contains((key.Environment, key.Kind, key.Name, key.Sha256)));
        Volatile.Write(ref _states, states);
        Volatile.Write(ref _groups, [.. groups]);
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
                new KeyValuePair<string, object?>(EnvironmentTag, group.Environment),
                new KeyValuePair<string, object?>(KindTag, group.Kind),
                new KeyValuePair<string, object?>(NameTag, group.Name));
        }

        return measurements;
    }

    [LoggerMessage(EventId = 1, EventName = "EnvironmentCertificateExpiring", Level = LogLevel.Warning,
        Message = "Environment {Environment} TLS {Kind} {Name} has a certificate that expires in {RemainingDays} day(s) "
            + "({Stage}, SHA-256 {Sha256Prefix}).")]
    private static partial void LogExpiring(ILogger logger, string environment, string kind, string name,
        int remainingDays, string stage, string sha256Prefix);

    [LoggerMessage(EventId = 2, EventName = "EnvironmentCertificateExpired", Level = LogLevel.Error,
        Message = "Environment {Environment} TLS {Kind} {Name} has an expired certificate ({RemainingDays} day(s), "
            + "{Stage}, SHA-256 {Sha256Prefix}).")]
    private static partial void LogExpired(ILogger logger, string environment, string kind, string name,
        int remainingDays, string stage, string sha256Prefix);

    [LoggerMessage(EventId = 3, EventName = "EnvironmentCertificateReadFailed", Level = LogLevel.Error,
        Message = "The certificates of environment {Environment} could not be read ({ExceptionType}).")]
    private static partial void LogEnvironmentFailed(ILogger logger, string environment, string? exceptionType);

    [LoggerMessage(EventId = 4, EventName = "EnvironmentCertificateCheckFailed", Level = LogLevel.Error,
        Message = "The environment certificate check failed ({ExceptionType}).")]
    private static partial void LogCheckFailed(ILogger logger, string? exceptionType);

    private sealed record Entry(string Environment, string Kind, string Name, string Sha256, DateTimeOffset NotAfter);

    private sealed record Group(string Environment, string Kind, string Name, DateTimeOffset NotAfter);

    private sealed record EnvironmentState(Entry[] Entries, Group[] Groups);

    private readonly record struct LogKey(string Environment, string Kind, string Name, string Sha256,
        CertificateExpiryStage Stage);
}
