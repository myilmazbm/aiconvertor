using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Configuration;

namespace AiConvertor.Gateway.Hosting;

/// <summary>
/// Trafik, işletim ve HTTPS trafik dinleyicilerinin adresleri (docs/mimari.md §3). Rolden bağımsızdır: <c>worker</c>
/// rolü de aynı anahtarları okur.
/// </summary>
public sealed class GatewayListenerOptions
{
    internal const string Section = "Gateway:Listeners";
    internal const string TrafficKey = Section + ":Traffic";
    internal const string OperationsKey = Section + ":Operations";
    internal const string HttpsKey = Section + ":Https";

    internal const string SectionValueMessage = Section + " must be a section, not a value.";

    private const int DefaultTrafficPort = 8080;
    private const int DefaultOperationsPort = 9090;

    private const string KnownKeysText =
        TrafficKey + ", " + OperationsKey + ", " + HttpsKey + ", " + GatewayListenerLimits.Section;

    // Yalnız değer taşıyan dinleyici anahtarları; Limits bölümdür ve alt anahtarlarını GatewayListenerLimits denetler.
    private static readonly string[] ValueKeys = [TrafficKey, OperationsKey, HttpsKey];

    // Değerler yalnız Load'un denetiminden geçerek atanır (9cM-9; GatewayListenerLimits emsali): dışarıda kurulan nesne
    // adres ve port kuralını atlatamaz.
    internal GatewayListenerOptions()
    {
    }

    /// <summary>Trafik dinleyicisi; varsayılanı <c>0.0.0.0:8080</c>.</summary>
    public IPEndPoint TrafficEndPoint { get; internal init; } = new(IPAddress.Any, DefaultTrafficPort);

    /// <summary>İşletim dinleyicisi; varsayılanı <c>0.0.0.0:9090</c>.</summary>
    public IPEndPoint OperationsEndPoint { get; internal init; } = new(IPAddress.Any, DefaultOperationsPort);

    /// <summary>
    /// HTTPS trafik dinleyicisi (K-031 (h)); yalnız <c>Gateway:Listeners:Https</c> verilmişse doludur. Varsayılanı
    /// yoktur: anahtar yoksa dinleyici açılmaz.
    /// </summary>
    public IPEndPoint? HttpsEndPoint { get; internal init; }

    /// <summary>
    /// Trafik dinleyicilerinin isteğe bağlı bağlantı, veri hızı ve HTTP/2 akış sınırları
    /// (<c>Gateway:Listeners:Limits:*</c>). Varsayılanı boştur: bugünkü davranış korunur.
    /// </summary>
    public GatewayListenerLimits Limits { get; internal init; } = new();

    /// <summary>
    /// <c>Gateway:Listeners:Traffic</c>, <c>Gateway:Listeners:Operations</c>, <c>Gateway:Listeners:Https</c> ve
    /// <c>Gateway:Listeners:Limits:*</c> anahtarlarını okur. Adres açık port içermelidir: IPv4 için <c>adres:port</c>,
    /// IPv6 için <c>[adres]:port</c>. <c>Gateway:Listeners</c> bölümünün kendi değeri, bu bölümde dört anahtardan başkası,
    /// üç adres anahtarının alt anahtarı, <c>Limits</c> bölümünün kendi değeri, geçersiz değer, iki dinleyicinin 0 dışında
    /// aynı portu ve geçersiz sınır (<see cref="GatewayListenerLimits"/>) <see cref="GatewayConfigurationException"/>
    /// verir; ileti anahtarın yolunu anar, değeri içermez.
    /// </summary>
    public static GatewayListenerOptions Load(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        RejectUnknownKeys(configuration);
        var traffic = ReadEndPoint(configuration, TrafficKey, DefaultTrafficPort);
        var operations = ReadEndPoint(configuration, OperationsKey, DefaultOperationsPort);
        var https = configuration[HttpsKey] is { } httpsValue ? ParseEndPoint(HttpsKey, httpsValue) : null;
        var limits = GatewayListenerLimits.Read(configuration);

        // İstek, dinleyicisine yerel portla atanır; adresleri farklı olsa da aynı port iki dinleyiciyi ayırt edilemez kılar.
        if (operations.Port != 0 && operations.Port == traffic.Port)
        {
            throw new GatewayConfigurationException(
                $"{OperationsKey} must not use the same port as {TrafficKey}; only port 0 may be shared.");
        }

        if (https is { Port: not 0 } && (https.Port == traffic.Port || https.Port == operations.Port))
        {
            throw new GatewayConfigurationException(
                $"{HttpsKey} must not use the same port as {TrafficKey} or {OperationsKey}; only port 0 may be shared.");
        }

        return new GatewayListenerOptions
        {
            TrafficEndPoint = traffic,
            OperationsEndPoint = operations,
            HttpsEndPoint = https,
            Limits = limits,
        };
    }

    /// <summary>
    /// Açık portlu IP uç noktasını ayrıştırır. IPv4 adresi kanonik yazımıyla (ör. <c>127.0.0.1</c>), IPv6 adresi köşeli
    /// parantez içinde verilir.
    /// </summary>
    internal static bool TryParseEndPoint(string value, [NotNullWhen(true)] out IPEndPoint? endPoint)
    {
        endPoint = null;

        // IPEndPoint.TryParse portsuz adrese port 0 verir ve "8080"i IPv4 adresi (0.0.31.144) sayar; port ayırıcısı
        // yapısal olarak denetlenir.
        var separator = value.LastIndexOf(':');
        if (separator <= 0)
        {
            return false;
        }

        var address = value.AsSpan(0, separator);
        var bracketed = address[0] == '[';
        if (bracketed ? address[^1] != ']' : address.Contains(':'))
        {
            return false;
        }

        if (!IPEndPoint.TryParse(value, out var parsed))
        {
            return false;
        }

        // IPAddress kısaltılmış IPv4 yazımlarını da kabul eder ("127.1", "8080"); yalnız kanonik yazım geçer.
        var valid = bracketed
            ? parsed.AddressFamily == AddressFamily.InterNetworkV6
            : parsed.AddressFamily == AddressFamily.InterNetwork
                && address.Equals(parsed.Address.ToString(), StringComparison.Ordinal);
        if (!valid)
        {
            return false;
        }

        endPoint = parsed;
        return true;
    }

    // Yazım hatalı ya da yanlış yere konmuş anahtar sessizce yok sayılsaydı işletmeci var sanılan bir dinleyici ya da
    // sınırla çalışırdı (fail-closed; 9bM-5, 9bG-3). Karşılaştırma IConfiguration gibi büyük/küçük harf duyarsızdır.
    private static void RejectUnknownKeys(IConfiguration configuration)
    {
        // Bölüme verilen değer (ör. Gateway__Listeners=0.0.0.0:80) hiçbir dinleyiciyi açmaz; yok sayılsaydı işletmeci
        // var sanılan bir adresle çalışırdı (9cM-3, 9cG-1). Bölümün alt anahtarları ayrıca okunur.
        var section = configuration.GetSection(Section);
        if (section.Value is not null)
        {
            throw new GatewayConfigurationException(SectionValueMessage);
        }

        foreach (var child in section.GetChildren())
        {
            if (string.Equals(child.Path, GatewayListenerLimits.Section, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var key = Array.Find(ValueKeys, k => string.Equals(k, child.Path, StringComparison.OrdinalIgnoreCase))
                ?? throw new GatewayConfigurationException(
                    $"{child.Path} is not a known listener key; the keys are {KnownKeysText}.");
            if (child.GetChildren().Any())
            {
                throw new GatewayConfigurationException($"{key} must be a value, not a section.");
            }
        }
    }

    private static IPEndPoint ReadEndPoint(IConfiguration configuration, string key, int defaultPort) =>
        configuration[key] is { } value ? ParseEndPoint(key, value) : new IPEndPoint(IPAddress.Any, defaultPort);

    private static IPEndPoint ParseEndPoint(string key, string value)
    {
        // Değer mesaja yazılmaz; hatalı değer yapılandırmayı yazana zaten bellidir.
        if (!TryParseEndPoint(value, out var endPoint))
        {
            throw new GatewayConfigurationException(
                $"{key} must be an IP address with an explicit port: 'address:port' for IPv4 or '[address]:port' "
                + "for IPv6, for example 0.0.0.0:8080 or [::]:8080.");
        }

        return endPoint;
    }
}
