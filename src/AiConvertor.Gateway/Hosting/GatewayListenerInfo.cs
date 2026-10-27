using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace AiConvertor.Gateway.Hosting;

/// <summary>
/// Trafik, işletim ve HTTPS trafik dinleyicilerinin portları. Kestrel, port 0 ile açılan dinleyicinin gerçek portunu
/// bağlamadan sonra <see cref="ListenOptions"/>'a yazar; port buradan okunur (testler port 0 kullanır, docs/mimari.md
/// §3).
/// </summary>
public sealed class GatewayListenerInfo
{
    private ListenOptions? _traffic;
    private ListenOptions? _operations;
    private ListenOptions? _https;

    internal GatewayListenerInfo()
    {
    }

    /// <summary>
    /// Trafik dinleyicisinin portu. Port 0 ile açılan dinleyici henüz bağlanmadıysa
    /// <see cref="InvalidOperationException"/>.
    /// </summary>
    public int TrafficPort => RequirePort(BoundTrafficPort, "The traffic listener has not been bound yet.");

    /// <summary>
    /// İşletim dinleyicisinin portu. Port 0 ile açılan dinleyici henüz bağlanmadıysa
    /// <see cref="InvalidOperationException"/>.
    /// </summary>
    public int OperationsPort => RequirePort(BoundOperationsPort, "The operations listener has not been bound yet.");

    /// <summary>
    /// HTTPS trafik dinleyicisinin portu. Dinleyici yapılandırılmamışsa ya da port 0 ile açılıp henüz bağlanmadıysa
    /// <see cref="InvalidOperationException"/>. İşletim uçları bu portta yoktur.
    /// </summary>
    public int HttpsPort =>
        RequirePort(BoundHttpsPort, "The HTTPS listener is not configured or has not been bound yet.");

    // İstek yolu bu değerleri istisnasız okur: bağlanmamış ya da yapılandırılmamış dinleyici 0 verir ve gerçek bir
    // bağlantının yerel portu 0 olmadığından hiçbir istekle eşleşmez.
    internal int BoundTrafficPort => PortOf(Volatile.Read(ref _traffic));

    internal int BoundOperationsPort => PortOf(Volatile.Read(ref _operations));

    internal int BoundHttpsPort => PortOf(Volatile.Read(ref _https));

    internal void SetTraffic(ListenOptions listenOptions) => Volatile.Write(ref _traffic, listenOptions);

    internal void SetOperations(ListenOptions listenOptions) => Volatile.Write(ref _operations, listenOptions);

    internal void SetHttps(ListenOptions listenOptions) => Volatile.Write(ref _https, listenOptions);

    private static int PortOf(ListenOptions? listenOptions) => listenOptions?.IPEndPoint?.Port ?? 0;

    private static int RequirePort(int port, string message) =>
        port != 0 ? port : throw new InvalidOperationException(message);
}
