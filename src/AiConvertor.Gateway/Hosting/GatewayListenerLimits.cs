using System.Globalization;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Configuration;

namespace AiConvertor.Gateway.Hosting;

/// <summary>
/// Trafik dinleyicilerinin isteğe bağlı sınırları (<c>Gateway:Listeners:Limits:*</c>; M3 kabulü 3G-1). Her özellik null
/// ise anahtar verilmemiştir ve bugünkü davranış korunur: Kestrel'in değeri atanmaz, bağlantı sınırlayıcısı kurulmaz.
/// <list type="bullet">
/// <item><see cref="MaxConnections"/> ve <see cref="MaxConnectionsPerAddress"/>: düz ve HTTPS trafik dinleyicilerinin
/// ortak eşzamanlı bağlantı sınırları (<see cref="TrafficConnectionLimiter"/>); işletim dinleyicisi sayılmaz.</item>
/// <item>Veri hızları, HTTP/2 akış sınırı ve istek başlıklarının zaman aşımı: Kestrel'in sunucu geneli sınırlarıdır ve
/// işletim dinleyicisini de kapsar.</item>
/// </list>
/// </summary>
public sealed class GatewayListenerLimits
{
    internal const string Section = "Gateway:Listeners:Limits";
    internal const string MaxConnectionsKey = Section + ":MaxConnections";
    internal const string MaxConnectionsPerAddressKey = Section + ":MaxConnectionsPerAddress";
    internal const string MinRequestBodyBytesPerSecondKey = Section + ":MinRequestBodyBytesPerSecond";
    internal const string MinRequestBodyGraceSecondsKey = Section + ":MinRequestBodyGraceSeconds";
    internal const string MinResponseBytesPerSecondKey = Section + ":MinResponseBytesPerSecond";
    internal const string MinResponseGraceSecondsKey = Section + ":MinResponseGraceSeconds";
    internal const string Http2MaxStreamsPerConnectionKey = Section + ":Http2MaxStreamsPerConnection";
    internal const string RequestHeadersTimeoutSecondsKey = Section + ":RequestHeadersTimeoutSeconds";

    /// <summary>Kestrel'in en düşük veri hızı varsayılanı (bayt/sn); yalnız öteki yarı verilince kullanılır.</summary>
    internal const int KestrelDefaultBytesPerSecond = 240;

    /// <summary>Kestrel'in en düşük veri hızı ödemesiz süresi varsayılanı (sn).</summary>
    internal const int KestrelDefaultGraceSeconds = 5;

    // Kestrel MinDataRate'in ödemesiz süresini 1 sn'lik heartbeat aralığından büyük ister; 1 sn çerçevede
    // ArgumentOutOfRangeException verirdi (Karar 2).
    private const int MinGraceSeconds = 2;

    private static readonly Limit[] Limits =
    [
        new(MaxConnectionsKey, 1, 1_000_000),
        new(MaxConnectionsPerAddressKey, 1, 1_000_000),
        new(MinRequestBodyBytesPerSecondKey, 1, 1_000_000_000),
        new(MinRequestBodyGraceSecondsKey, MinGraceSeconds, 300),
        new(MinResponseBytesPerSecondKey, 1, 1_000_000_000),
        new(MinResponseGraceSecondsKey, MinGraceSeconds, 300),
        new(Http2MaxStreamsPerConnectionKey, 1, 1_000),
        new(RequestHeadersTimeoutSecondsKey, 1, 300),
    ];

    // Değerler yalnız Read'in denetiminden geçerek atanır (9bM-6): dışarıda kurulan nesne aralık ve biçim kuralını
    // atlatamaz.
    internal GatewayListenerLimits()
    {
    }

    /// <summary>Toplam eşzamanlı trafik bağlantısı (1–1 000 000).</summary>
    public int? MaxConnections { get; internal init; }

    /// <summary>
    /// Bir uzak adres bölümünden (IPv4 adresi ya da IPv6 /64) eşzamanlı trafik bağlantısı (1–1 000 000; ikisi de
    /// verilirse <see cref="MaxConnections"/>'tan büyük olamaz).
    /// </summary>
    public int? MaxConnectionsPerAddress { get; internal init; }

    /// <summary>İstek gövdesinin en düşük veri hızı (bayt/sn; 1–1 000 000 000).</summary>
    public int? MinRequestBodyBytesPerSecond { get; internal init; }

    /// <summary>İstek gövdesi hızının ödemesiz süresi (sn; 2–300).</summary>
    public int? MinRequestBodyGraceSeconds { get; internal init; }

    /// <summary>Yanıtın en düşük veri hızı (bayt/sn; 1–1 000 000 000).</summary>
    public int? MinResponseBytesPerSecond { get; internal init; }

    /// <summary>Yanıt hızının ödemesiz süresi (sn; 2–300).</summary>
    public int? MinResponseGraceSeconds { get; internal init; }

    /// <summary>HTTP/2 bağlantısı başına eşzamanlı akış (1–1 000).</summary>
    public int? Http2MaxStreamsPerConnection { get; internal init; }

    /// <summary>
    /// İstek başlıklarının alınma süresi (sn; 1–300; 9bG-2). Verilmezse Kestrel'in değeri (30 sn) kalır. Başlığı yarım
    /// kalan bağlantı <see cref="MaxConnections"/> yuvasını en çok bu süre kadar tutar.
    /// </summary>
    public int? RequestHeadersTimeoutSeconds { get; internal init; }

    /// <summary>Bağlantı sınırlarından biri verildi: <see cref="TrafficConnectionLimiter"/> kurulur.</summary>
    internal bool HasConnectionLimit => MaxConnections is not null || MaxConnectionsPerAddress is not null;

    /// <summary>
    /// <c>Gateway:Listeners:Limits</c> bölümünü okur. Değer yalnız ASCII rakamlarından oluşur (işaret, boşluk, ayırıcı ve
    /// üs yok; <see cref="NumberStyles.None"/>); null değerli anahtar verilmemiş sayılır (öteki dinleyici anahtarları
    /// gibi). Bölümün kendi değeri, bilinmeyen anahtar, alt anahtarlı anahtar, sayı olmayan ya da aralık dışı değer ve
    /// <c>MaxConnectionsPerAddress</c> &gt; <c>MaxConnections</c> <see cref="GatewayConfigurationException"/> verir;
    /// ileti anahtarı ve aralığı anar, değeri içermez.
    /// </summary>
    internal static GatewayListenerLimits Read(IConfiguration configuration)
    {
        // Bölüme verilen değer (ör. Gateway__Listeners__Limits=100) hiçbir sınırı kurmaz; yok sayılsaydı işletmeci var
        // sanılan bir sınırla çalışırdı (9bM-5).
        var section = configuration.GetSection(Section);
        if (section.Value is not null)
        {
            throw new GatewayConfigurationException($"{Section} must be a section, not a value.");
        }

        var values = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var child in section.GetChildren())
        {
            // Yazım hatalı anahtar sessizce yok sayılsaydı işletmeci var sanılan bir sınırla çalışırdı (fail-closed).
            var limit = Array.Find(Limits, l => string.Equals(l.Key, child.Path, StringComparison.OrdinalIgnoreCase))
                ?? throw new GatewayConfigurationException(
                    $"{child.Path} is not a known listener limit; the keys are {string.Join(", ", Limits.Select(l => l.Key))}.");
            var nested = child.GetChildren().Any();
            if (child.Value is null && !nested)
            {
                continue;
            }

            if (nested || !int.TryParse(child.Value, NumberStyles.None, CultureInfo.InvariantCulture, out var value)
                || value < limit.Min || value > limit.Max)
            {
                throw new GatewayConfigurationException(string.Create(CultureInfo.InvariantCulture,
                    $"{limit.Key} must be a whole number from {limit.Min} to {limit.Max}, written with digits only."));
            }

            values[limit.Key] = value;
        }

        var limits = new GatewayListenerLimits
        {
            MaxConnections = Get(values, MaxConnectionsKey),
            MaxConnectionsPerAddress = Get(values, MaxConnectionsPerAddressKey),
            MinRequestBodyBytesPerSecond = Get(values, MinRequestBodyBytesPerSecondKey),
            MinRequestBodyGraceSeconds = Get(values, MinRequestBodyGraceSecondsKey),
            MinResponseBytesPerSecond = Get(values, MinResponseBytesPerSecondKey),
            MinResponseGraceSeconds = Get(values, MinResponseGraceSecondsKey),
            Http2MaxStreamsPerConnection = Get(values, Http2MaxStreamsPerConnectionKey),
            RequestHeadersTimeoutSeconds = Get(values, RequestHeadersTimeoutSecondsKey),
        };
        if (limits.MaxConnectionsPerAddress > limits.MaxConnections)
        {
            throw new GatewayConfigurationException(
                $"{MaxConnectionsPerAddressKey} must not be greater than {MaxConnectionsKey}.");
        }

        return limits;
    }

    /// <summary>
    /// Verilen değerleri Kestrel'in sunucu geneli sınırlarına uygular; verilmeyen sınır atanmaz. Hızla ödemesiz süreden
    /// yalnız biri verilmişse öteki Kestrel'in o anki (varsayılan) değerini korur.
    /// </summary>
    internal void ApplyTo(KestrelServerLimits limits)
    {
        if (MinRequestBodyBytesPerSecond is not null || MinRequestBodyGraceSeconds is not null)
        {
            limits.MinRequestBodyDataRate =
                Merge(limits.MinRequestBodyDataRate, MinRequestBodyBytesPerSecond, MinRequestBodyGraceSeconds);
        }

        if (MinResponseBytesPerSecond is not null || MinResponseGraceSeconds is not null)
        {
            limits.MinResponseDataRate =
                Merge(limits.MinResponseDataRate, MinResponseBytesPerSecond, MinResponseGraceSeconds);
        }

        if (Http2MaxStreamsPerConnection is { } streams)
        {
            limits.Http2.MaxStreamsPerConnection = streams;
        }

        if (RequestHeadersTimeoutSeconds is { } headersTimeout)
        {
            limits.RequestHeadersTimeout = TimeSpan.FromSeconds(headersTimeout);
        }
    }

    private static MinDataRate Merge(MinDataRate? current, int? bytesPerSecond, int? graceSeconds) =>
        new(bytesPerSecond ?? current?.BytesPerSecond ?? KestrelDefaultBytesPerSecond,
            graceSeconds is { } grace
                ? TimeSpan.FromSeconds(grace)
                : current?.GracePeriod ?? TimeSpan.FromSeconds(KestrelDefaultGraceSeconds));

    private static int? Get(Dictionary<string, int> values, string key) =>
        values.TryGetValue(key, out var value) ? value : null;

    private sealed record Limit(string Key, int Min, int Max);
}
