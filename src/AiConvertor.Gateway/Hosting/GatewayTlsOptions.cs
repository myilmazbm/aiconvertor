namespace AiConvertor.Gateway.Hosting;

/// <summary>
/// K-032: Worker'ın HTTPS trafik dinleyicisinin el sıkışma süresi. Yalnız DI ile verilir; yapılandırmadan okunmaz
/// (<c>ControlPlaneTlsOptions</c> emsali). Host testlerinin fikstürleri de kurabilsin diye geneldir: IVT Gateway'in iç
/// tiplerini yalnız Gateway.Tests'e açar.
/// </summary>
public sealed class GatewayTlsOptions
{
    internal const string InvalidHandshakeTimeoutMessage =
        "GatewayTlsOptions.HandshakeTimeout must be between 1 and 60 seconds.";

    /// <summary>Ürün varsayılanı; Kestrel'in varsayılanına örtük olarak dayanılmaz.</summary>
    public static readonly TimeSpan DefaultHandshakeTimeout = TimeSpan.FromSeconds(10);

    public static readonly TimeSpan MinHandshakeTimeout = TimeSpan.FromSeconds(1);

    /// <summary>Süre kimliksiz istemciye karşı bir DoS sınırıdır; üst sınır bu yüzden vardır.</summary>
    public static readonly TimeSpan MaxHandshakeTimeout = TimeSpan.FromSeconds(60);

    /// <summary>Ürün varsayılanı (<see cref="HandshakeTimeout"/> = 10 sn).</summary>
    public static GatewayTlsOptions Default { get; } = new();

    /// <summary>
    /// [<see cref="MinHandshakeTimeout"/>, <see cref="MaxHandshakeTimeout"/>] dışı değer başlatmayı durdurur.
    /// </summary>
    public TimeSpan HandshakeTimeout { get; init; } = DefaultHandshakeTimeout;

    /// <summary>
    /// Aralık dışı değerde (sonsuz, sıfır ve negatif dahil) <see cref="GatewayConfigurationException"/> fırlatır.
    /// </summary>
    internal void Validate()
    {
        if (HandshakeTimeout < MinHandshakeTimeout || HandshakeTimeout > MaxHandshakeTimeout)
        {
            throw new GatewayConfigurationException(InvalidHandshakeTimeoutMessage);
        }
    }
}
