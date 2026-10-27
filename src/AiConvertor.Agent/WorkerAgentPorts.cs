using System.Diagnostics.Metrics;
using AiConvertor.Core.Sync;

namespace AiConvertor.Agent;

/// <summary>
/// <see cref="WorkerAgent"/>'ın isteğe bağlı portları (docs/mimari.md §2 "Kurucu portları", M7 kabulü 7M-6). Verilmeyen
/// port null'dır ve Agent onun işini yapmaz; <see cref="None"/> boş kümedir. Yeni isteğe bağlı port kurucuya parametre
/// olarak değil, bu kayda özellik olarak eklenir.
/// </summary>
public sealed record WorkerAgentPorts
{
    /// <summary>Boş port kümesi: bütün portlar null'dır. Null port kümesi bununla aynı davranır.</summary>
    public static WorkerAgentPorts None { get; } = new();

    /// <summary>Metrik fabrikası; Host DI'daki fabrikayı verir, null ise Agent kendi Meter'ını kurar.</summary>
    public IMeterFactory? MeterFactory { get; init; }

    /// <summary>
    /// Sayaç alışverişi portu (Gateway uygular). Verilirse senkron oturumunda sayaç turu döngüsü çalışır; null ise döngü
    /// kurulmaz ve hiçbir <c>counters</c> isteği gönderilmez.
    /// </summary>
    public ICounterExchange? CounterExchange { get; init; }

    /// <summary>
    /// Kimlik kümesi etkinleştirme portu (Policies uygular). Verilirse senkron <c>identity_since</c> gönderir, kümeyi çeker
    /// ve <c>identity-set.bin</c>'i okur ve yazar; null ise bunların hiçbiri yapılmaz.
    /// </summary>
    public IIdentityActivator? IdentityActivator { get; init; }

    /// <summary>
    /// Trafik logu kaynağı portu (Gateway uygular). Verilirse trafik döneminde log gönderim döngüsü çalışır; null ise döngü
    /// kurulmaz ve hiçbir log isteği gönderilmez.
    /// </summary>
    public ITrafficLogSource? LogSource { get; init; }

    /// <summary>
    /// İzleme portu (Gateway uygular). Verilirse senkron istekleri <c>tracing_id</c> taşır ve <c>tracing</c> satırı porta
    /// aktarılır; null ise parametre gönderilmez.
    /// </summary>
    public ITracingControl? TracingControl { get; init; }
}
