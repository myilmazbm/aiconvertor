using System.Collections.Frozen;
using System.Diagnostics.Metrics;
using AiConvertor.ControlPlane.Hosting;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Access;

/// <summary>
/// Reddin audit bütçesi (K-025): (eylem, özne) başına <see cref="Window"/>'lık sabit pencerede en çok
/// <see cref="Budgets"/>'teki kadar satır yazılır. <c>auth.login_failed</c>'ın öznesi kullanıcı adıdır (60),
/// <c>access.denied</c>'ın öznesi token kimliğidir (10). Bütçeyi aşan ret audit'e yazılmaz; yanıt değişmez,
/// <c>aiconvertor.controlplane.access.unaudited</c> (<c>action</c> etiketi) 1 artar ve (eylem, özne) başına pencere başına
/// bir <c>AuditSuppressed</c> Warning'i yazılır. Log yalnız eylemi ve bütçeyi taşır; kullanıcı adı ve token yazılmaz.
/// </summary>
/// <remarks>
/// Girdiler pencere bitince erişimde yenilenir; girdi sayısı <see cref="SweepThreshold"/>'u aşınca süresi dolanlar
/// süpürülür. Özneler var olan kullanıcılar ve doğrulanmış token'lardır; bu yüzden bellek sınırlıdır.
/// </remarks>
internal sealed partial class AuditBudget
{
    internal const string UnauditedName = "aiconvertor.controlplane.access.unaudited";
    internal const string ActionTag = "action";
    internal const int SweepThreshold = 10_000;

    internal static readonly TimeSpan Window = TimeSpan.FromSeconds(60);

    /// <summary>Eylem başına pencere bütçesi.</summary>
    internal static readonly FrozenDictionary<string, int> Budgets = new Dictionary<string, int>(StringComparer.Ordinal)
    {
        [AccessEndpoints.LoginFailedAction] = 60,
        [ManagementAuthorizationResultHandler.DeniedAction] = 10,
    }.ToFrozenDictionary(StringComparer.Ordinal);

    private readonly Lock _lock = new();
    private readonly Dictionary<(string Action, string Subject), Entry> _entries = [];
    private readonly Counter<long> _unaudited;
    private readonly TimeProvider _time;
    private readonly ILogger<AuditBudget> _logger;

    public AuditBudget(IMeterFactory meterFactory, TimeProvider time, ILogger<AuditBudget> logger)
    {
        ArgumentNullException.ThrowIfNull(meterFactory);
        _time = time;
        _logger = logger;
        _unaudited = meterFactory.Create(ControlPlaneMeter.Name).CreateCounter<long>(UnauditedName, "{rejection}",
            "Rejected management requests whose audit row was not written because the audit budget was exhausted.");
    }

    /// <summary>Girdi sayısı. Yalnız testler.</summary>
    internal int Count
    {
        get
        {
            lock (_lock)
            {
                return _entries.Count;
            }
        }
    }

    /// <summary>
    /// Bütçe varsa bir satırlık yer ayırır ve true döner; yoksa false döner, metriği artırır ve pencerede ilk kez
    /// Warning yazar.
    /// </summary>
    /// <exception cref="ArgumentException"><paramref name="action"/> bütçeli bir eylem değil.</exception>
    public bool TryConsume(string action, string subject)
    {
        ArgumentNullException.ThrowIfNull(action);
        ArgumentNullException.ThrowIfNull(subject);
        if (!Budgets.TryGetValue(action, out var budget))
        {
            throw new ArgumentException("The action has no audit budget.", nameof(action));
        }

        var now = _time.GetUtcNow();
        bool log;
        lock (_lock)
        {
            var key = (action, subject);
            if (!_entries.TryGetValue(key, out var entry) || now >= entry.Start + Window)
            {
                if (entry is null && _entries.Count >= SweepThreshold)
                {
                    Sweep(now);
                }

                entry = new Entry { Start = now };
                _entries[key] = entry;
            }

            if (entry.Used < budget)
            {
                entry.Used++;
                return true;
            }

            log = !entry.Logged;
            entry.Logged = true;
        }

        _unaudited.Add(1, new KeyValuePair<string, object?>(ActionTag, action));
        if (log)
        {
            LogSuppressed(_logger, action, budget);
        }

        return false;
    }

    private void Sweep(DateTimeOffset now)
    {
        List<(string, string)>? expired = null;
        foreach (var (key, entry) in _entries)
        {
            if (now >= entry.Start + Window)
            {
                (expired ??= []).Add(key);
            }
        }

        foreach (var key in expired ?? [])
        {
            _entries.Remove(key);
        }
    }

    [LoggerMessage(EventId = 1, EventName = "AuditSuppressed", Level = LogLevel.Warning,
        Message = "Audit rows for {Action} exceeded the budget of {Budget} per minute for one subject; further rows in "
            + "this window are counted but not written.")]
    private static partial void LogSuppressed(ILogger logger, string action, int budget);

    private sealed class Entry
    {
        public DateTimeOffset Start { get; init; }

        public int Used { get; set; }

        public bool Logged { get; set; }
    }
}
