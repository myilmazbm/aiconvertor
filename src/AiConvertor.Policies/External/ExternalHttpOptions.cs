namespace AiConvertor.Policies.External;

/// <summary>
/// Dış kimlik sağlayıcısı istemcisinin seçenekleri (K-031 (i); docs/politikalar.md "jwt"). Yalnız kodla verilir: Host'ta
/// DI'dan, testlerde DI kaydıyla. Yapılandırma dosyasından okunmaz (K-029'daki bileşen kanalı seçenekleri emsali).
/// </summary>
public sealed class ExternalHttpOptions
{
    internal static readonly TimeSpan MinConnectTimeout = TimeSpan.FromSeconds(1);
    internal static readonly TimeSpan MaxConnectTimeout = TimeSpan.FromSeconds(60);

    /// <summary>Ürün varsayılanı: 5 sn bağlantı süresi.</summary>
    public static ExternalHttpOptions Default { get; } = new();

    /// <summary>
    /// TCP bağlantısının ve TLS el sıkışmasının süre sınırı; 1–60 sn. İstemci kurulurken denetlenir; aralık dışında
    /// <see cref="ArgumentOutOfRangeException"/>.
    /// </summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(5);
}
