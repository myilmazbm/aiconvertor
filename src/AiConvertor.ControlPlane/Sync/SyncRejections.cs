using System.Collections.Frozen;
using System.Diagnostics.Metrics;
using System.Net;
using AiConvertor.ControlPlane.Hosting;
using AiConvertor.Core.Sync;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Sync;

/// <summary>
/// Reddedilen iç çağrıların izlenmesi (MR-15, K-023): her ret <c>aiconvertor.controlplane.sync.rejected</c> sayacını
/// <c>code</c> etiketiyle bir artırır; Warning log kod başına en çok <see cref="LogInterval"/>'de bir yazılır ve arada
/// bastırılan ret sayısını taşır. Meter <see cref="ControlPlaneMeter.Name"/> uygulamanın <see cref="IMeterFactory"/>'si ile
/// kurulur; ömrü fabrikanındır.
/// </summary>
/// <remarks>
/// Audit yazılmaz: kimliksiz ya da reddedilen çağrının depoya yazması DoS yüzeyidir (K-022'nin "401 yalnız loglanır"
/// kuralının iç protokoldeki karşılığı). Log token, sertifika, gövde ve secret yazmaz. Durum kod başına tektir ve
/// kodlar sabit kümedendir; saldırgan farklı kimliklerle belleği büyütemez.
/// </remarks>
internal sealed partial class SyncRejections
{
    public const string RejectedName = "aiconvertor.controlplane.sync.rejected";
    public const string CodeTag = "code";

    /// <summary>TLS el sıkışmasında reddedilen istemci sertifikasının kodu (<see cref="SyncErrorCodes"/> dışında).</summary>
    public const string HandshakeRejected = "handshake_rejected";

    /// <summary>
    /// İç dinleyicinin bağlantı sınırını (adres başına ya da toplam) aştığı için TLS'ten önce kapatılan bağlantının kodu
    /// (<see cref="SyncErrorCodes"/> dışında; <see cref="InternalConnectionLimiter"/>).
    /// </summary>
    public const string ConnectionLimit = "connection_limit";

    /// <summary>
    /// Gövdesi Kestrel'in en düşük veri hızının altında kaldığı (408) için yanıtsız kesilen iç isteğin kodu
    /// (<see cref="SyncErrorCodes"/> dışında; istemciye gövde yazılmaz, <see cref="InternalRouter"/>).
    /// </summary>
    public const string RequestTimeout = "request_timeout";

    /// <summary>Aynı kod için iki Warning log arasındaki en kısa süre.</summary>
    internal static readonly TimeSpan LogInterval = TimeSpan.FromSeconds(60);

    private const string NoSubject = "-";
    private const string UnknownAddress = "unknown";

    private readonly Counter<long> _rejected;
    private readonly TimeProvider _time;
    private readonly ILogger<SyncRejections> _logger;
    private readonly FrozenDictionary<string, LogState> _states;

    public SyncRejections(IMeterFactory meterFactory, TimeProvider time, ILogger<SyncRejections> logger)
    {
        ArgumentNullException.ThrowIfNull(meterFactory);
        _time = time;
        _logger = logger;
        _rejected = meterFactory.Create(ControlPlaneMeter.Name).CreateCounter<long>(RejectedName, "{rejection}",
            "Internal sync requests, TLS handshakes and connections rejected by the control plane.");
        _states = SyncErrorCodes.All.Append(HandshakeRejected).Append(ConnectionLimit).Append(RequestTimeout)
            .ToFrozenDictionary(code => code, _ => new LogState(), StringComparer.Ordinal);
    }

    /// <summary>
    /// Reddi kaydeder. <paramref name="subject"/> kimlik bilgisidir (ör. <c>worker &lt;ortam&gt;/&lt;id&gt;</c>); secret
    /// taşımamalıdır.
    /// </summary>
    /// <exception cref="ArgumentException"><paramref name="code"/> bilinen bir kod değil.</exception>
    public void Record(string code, IPAddress? remote, string? subject)
    {
        if (!_states.TryGetValue(code, out var state))
        {
            throw new ArgumentException("The code is not an internal protocol rejection code.", nameof(code));
        }

        _rejected.Add(1, new KeyValuePair<string, object?>(CodeTag, code));

        long suppressed;
        lock (state.Gate)
        {
            var now = _time.GetUtcNow();
            if (state.LastLogged is { } last && now - last < LogInterval)
            {
                state.Suppressed++;
                return;
            }

            suppressed = state.Suppressed;
            state.Suppressed = 0;
            state.LastLogged = now;
        }

        LogRejected(_logger, code, Describe(remote), subject ?? NoSubject, suppressed);
    }

    private static string Describe(IPAddress? remote) => SyncResponses.Address(remote) ?? UnknownAddress;

    [LoggerMessage(Level = LogLevel.Warning,
        Message = "Internal sync request rejected with {Code} from {RemoteAddress} ({Subject}); {Suppressed} similar "
            + "rejection(s) suppressed since the last entry.")]
    private static partial void LogRejected(ILogger logger, string code, string remoteAddress, string subject,
        long suppressed);

    private sealed class LogState
    {
        public Lock Gate { get; } = new();

        public DateTimeOffset? LastLogged { get; set; }

        public long Suppressed { get; set; }
    }
}
