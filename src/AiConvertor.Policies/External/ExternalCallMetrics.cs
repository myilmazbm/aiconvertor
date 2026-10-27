using System.Diagnostics.Metrics;

namespace AiConvertor.Policies.External;

/// <summary>
/// Dış kimlik sağlayıcısı çağrılarının metrikleri (Meter <c>AiConvertor.Policies</c>; docs/politikalar.md
/// "oauth2-introspection"). Fabrika verilmişse Meter ondan alınır ve fabrikanındır; verilmemişse burada kurulur ve
/// <see cref="Dispose"/> onu kapatır.
/// </summary>
internal sealed class ExternalCallMetrics : IDisposable
{
    internal const string MeterName = "AiConvertor.Policies";
    internal const string CallsRejectedName = "aiconvertor.policies.external.calls.rejected";

    /// <summary>Ret sayacının etiketi; değeri <see cref="ConcurrencyReason"/>.</summary>
    internal const string ReasonTag = "reason";

    internal const string ConcurrencyReason = "concurrency";

    private readonly bool _ownsMeter;
    private readonly Counter<long> _callsRejected;

    /// <param name="meterFactory">Host'un fabrikası; null ise Meter burada kurulur.</param>
    internal ExternalCallMetrics(IMeterFactory? meterFactory)
    {
        _ownsMeter = meterFactory is null;
        Meter = meterFactory?.Create(MeterName) ?? new Meter(MeterName);
        _callsRejected = Meter.CreateCounter<long>(CallsRejectedName, "{call}",
            "External identity provider calls that were not made, tagged by reason (concurrency: the per-endpoint "
            + "limit of concurrent calls was reached and the request got 401 ERR-407).");
    }

    /// <summary>Meter; testler dinleyiciyi bu örneğe göre süzer.</summary>
    internal Meter Meter { get; }

    /// <summary>Yapılmayan bir çağrıyı <paramref name="reason"/> etiketiyle sayar.</summary>
    internal void CallRejected(string reason) =>
        _callsRejected.Add(1, new KeyValuePair<string, object?>(ReasonTag, reason));

    public void Dispose()
    {
        if (_ownsMeter)
        {
            Meter.Dispose();
        }
    }
}
