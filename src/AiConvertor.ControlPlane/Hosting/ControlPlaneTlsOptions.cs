namespace AiConvertor.ControlPlane.Hosting;

/// <summary>
/// K-032: kontrol düzleminin sunucu TLS uçlarının (iç dinleyici, yönetim HTTPS dinleyicisi) el sıkışma süresi.
/// Yalnız DI ile verilir; yapılandırmadan okunmaz (K-029'daki Agent kanal seçenekleri emsali). Host testleri de
/// kurabilsin diye geneldir.
/// </summary>
public sealed class ControlPlaneTlsOptions
{
    internal const string InvalidHandshakeTimeoutMessage =
        "ControlPlaneTlsOptions.HandshakeTimeout must be between 1 and 60 seconds.";

    /// <summary>Ürün varsayılanı; Kestrel'in varsayılanına örtük olarak dayanılmaz.</summary>
    public static readonly TimeSpan DefaultHandshakeTimeout = TimeSpan.FromSeconds(10);

    public static readonly TimeSpan MinHandshakeTimeout = TimeSpan.FromSeconds(1);

    /// <summary>Süre kimliksiz istemciye karşı bir DoS sınırıdır (K-023); üst sınır bu yüzden vardır.</summary>
    public static readonly TimeSpan MaxHandshakeTimeout = TimeSpan.FromSeconds(60);

    /// <summary>Ürün varsayılanı (<see cref="HandshakeTimeout"/> = 10 sn).</summary>
    public static ControlPlaneTlsOptions Default { get; } = new();

    /// <summary>
    /// [<see cref="MinHandshakeTimeout"/>, <see cref="MaxHandshakeTimeout"/>] dışı değer başlatmayı durdurur.
    /// </summary>
    public TimeSpan HandshakeTimeout { get; init; } = DefaultHandshakeTimeout;

    /// <summary>
    /// Aralık dışı değerde (sonsuz, sıfır ve negatif dahil) <see cref="ControlPlaneConfigurationException"/> fırlatır.
    /// </summary>
    internal void Validate()
    {
        if (HandshakeTimeout < MinHandshakeTimeout || HandshakeTimeout > MaxHandshakeTimeout)
        {
            throw new ControlPlaneConfigurationException(InvalidHandshakeTimeoutMessage);
        }
    }
}
