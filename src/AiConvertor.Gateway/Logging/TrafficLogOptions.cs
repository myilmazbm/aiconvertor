namespace AiConvertor.Gateway.Logging;

/// <summary>
/// Trafik logu kuyruğunun seçenekleri (K-036 (a)). Yalnız DI ile verilir; yapılandırma anahtarı yoktur
/// (<see cref="Hosting.GatewayTlsOptions"/> emsali). Sonradan eklenen kayıt <c>AddGateway</c>'in varsayılanını yener.
/// Host testlerinin fikstürleri de kurabilsin diye geneldir: IVT Gateway'in iç tiplerini yalnız Gateway.Tests'e açar.
/// </summary>
public sealed class TrafficLogOptions
{
    /// <summary>Ürün varsayılanı: 10 000 kayıt.</summary>
    public const int DefaultQueueCapacity = 10_000;

    public const int MinQueueCapacity = 1;

    /// <summary>Üst sınır belleği sınırlar: kayıt başına yol en çok 2 048 karakterdir.</summary>
    public const int MaxQueueCapacity = 1_000_000;

    /// <summary>Ürün varsayılanı (<see cref="QueueCapacity"/> = 10 000).</summary>
    public static TrafficLogOptions Default { get; } = new();

    /// <summary>
    /// Kuyruğun kayıt kapasitesi: [<see cref="MinQueueCapacity"/>, <see cref="MaxQueueCapacity"/>]. Kuyruk doluyken gelen
    /// kayıt düşer. Aralık dışı değer kuyruk kurulurken (uygulama kurulurken) <see cref="ArgumentOutOfRangeException"/>
    /// fırlatır.
    /// </summary>
    public int QueueCapacity { get; init; } = DefaultQueueCapacity;
}
