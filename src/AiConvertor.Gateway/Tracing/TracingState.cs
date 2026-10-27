using AiConvertor.Core.Sync;

namespace AiConvertor.Gateway.Tracing;

/// <summary>
/// Worker'ın izleme durumu ve <see cref="ITracingControl"/> portu (K-036 (e); docs/gozlemlenebilirlik.md "İzleme").
/// Komut kalan süreyi taşır; bitiş Worker'ın monoton saatiyle hesaplanır: alındığı andaki zaman damgası
/// (<see cref="TimeProvider.GetTimestamp"/>) + <c>min(Seconds, 300)</c> sn. CP ile Worker arasındaki saat farkı ve
/// Worker'ın duvar saatinin ileri ya da geri alınması izleme süresini değiştirmez. DI tekilidir.
/// </summary>
/// <remarks>
/// Durum değişmez bir nesnedir ve <see cref="Volatile"/> ile okunur. İzleme kapalıyken istek başına iş tek okuma ve bir
/// karşılaştırmadır; <see cref="RequestTrace"/> kurulmaz. Süresi dolan oturumu ilk gören istek onu bir kez temizler.
/// </remarks>
internal sealed class TracingState : ITracingControl
{
    private readonly TimeProvider _time;
    private readonly GatewayMetrics _metrics;
    private Session? _session;

    public TracingState(TimeProvider time, GatewayMetrics metrics)
    {
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(metrics);
        _time = time;
        _metrics = metrics;
        _metrics.CreateTracingActive(() => IsActive ? 1 : 0);
    }

    /// <summary>İzleme şimdi açık mı (<c>aiconvertor.gateway.tracing.active</c>).</summary>
    public bool IsActive =>
        Volatile.Read(ref _session) is { } session && _time.GetTimestamp() < session.ExpiresAtTimestamp;

    /// <inheritdoc/>
    public void Apply(TracingCommand command)
    {
        var session = command.Seconds <= 0
            ? null
            : new Session(
                _time.GetTimestamp()
                    + (Math.Min(command.Seconds, SyncProtocol.MaxTracingSeconds) * _time.TimestampFrequency),
                command.ProxyId);
        Volatile.Write(ref _session, session);
    }

    /// <summary>
    /// İzleme şimdi açık ve süzgeç <paramref name="proxyId"/>'yi kapsıyorsa isteğin izini kurar ve
    /// <c>aiconvertor.gateway.tracing.requests</c>'i artırır; değilse null döner. Süzgeç null ise bütün proxy'ler izlenir.
    /// </summary>
    public RequestTrace? TryStart(string proxyId)
    {
        var session = Volatile.Read(ref _session);
        if (session is null)
        {
            return null;
        }

        if (_time.GetTimestamp() >= session.ExpiresAtTimestamp)
        {
            // Sonraki istekler yine tek okumayla döner; arada uygulanan yeni komut ezilmez.
            Interlocked.CompareExchange(ref _session, null, session);
            return null;
        }

        if (session.ProxyId is not null && !string.Equals(session.ProxyId, proxyId, StringComparison.Ordinal))
        {
            return null;
        }

        _metrics.TracingRequestStarted();
        return new RequestTrace(_time);
    }

    private sealed record Session(long ExpiresAtTimestamp, string? ProxyId);
}
