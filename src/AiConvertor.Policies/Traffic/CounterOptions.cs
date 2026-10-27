using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using AiConvertor.Core.Net;
using AiConvertor.Policies.Configuration;
using AiConvertor.Spi.Counters;
using AiConvertor.Spi.Policies;

namespace AiConvertor.Policies.Traffic;

/// <summary><c>key_by</c> değeri: sayacın ya da göstergenin kapsam içinde neye göre bölündüğü.</summary>
internal enum CounterKeyBy
{
    /// <summary><c>none</c>: bölüm yoktur.</summary>
    None,

    /// <summary><c>client_ip</c>: istemci ağı başına <c>ip:</c> bölümü.</summary>
    ClientIp,

    /// <summary><c>consumer</c>: doğrulanmış tüketici başına <c>consumer:</c> bölümü.</summary>
    Consumer,
}

/// <summary>
/// rate-limit ve quota'nın ortak alanları <c>key_by</c> ve <c>sync_mode</c> ile sayaç anahtarı
/// (docs/politikalar.md "rate-limit"). Bölüm kuralı concurrency-limit'le ortaktır.
/// </summary>
internal readonly record struct CounterOptions(CounterKeyBy KeyBy, CounterSyncMode SyncMode)
{
    /// <summary>
    /// İstemci adresi bölümünün tip öneki. Kalıcı ve birleştirilmiş sayaçlarda başka bölüm türleriyle
    /// (<see cref="ConsumerPrefix"/>) çakışmayı önler.
    /// </summary>
    internal const string ClientIpPrefix = "ip:";

    /// <summary>Tüketici bölümünün tip öneki.</summary>
    internal const string ConsumerPrefix = "consumer:";

    /// <summary>
    /// Kimliksiz isteklerin ortak tüketici bölümü. <c>*</c> tüketici id'sinde (<c>[a-z0-9-]</c>) bulunamaz; bölüm hiçbir
    /// tüketicininkiyle çakışmaz.
    /// </summary>
    internal const string AnonymousConsumerPartition = ConsumerPrefix + "*";

    /// <summary>İki alanı şema sırasıyla okur; hatalar okuyucuda birikir ve varsayılan döner.</summary>
    public static CounterOptions Read(PolicyConfigReader reader, JsonElement config, string path)
    {
        var keyBy = ReadKeyBy(reader, config, path);
        var syncMode = reader.ReadEnum(config, path, "sync_mode", ["local", "local+merge"], ["strict"], "local+merge");
        return new CounterOptions(
            keyBy,
            string.Equals(syncMode, "local", StringComparison.Ordinal) ? CounterSyncMode.Local : CounterSyncMode.LocalMerge);
    }

    /// <summary><c>key_by</c> alanı (varsayılan <c>none</c>); geçersiz değer <c>invalid_value</c>'dur.</summary>
    public static CounterKeyBy ReadKeyBy(PolicyConfigReader reader, JsonElement config, string path) =>
        reader.ReadEnum(config, path, "key_by", ["none", "client_ip", "consumer"], [], "none") switch
        {
            "client_ip" => CounterKeyBy.ClientIp,
            "consumer" => CounterKeyBy.Consumer,
            _ => CounterKeyBy.None,
        };

    /// <summary>Kapsam kullanım yerinin <c>ScopeKey</c>'idir; bölüm <c>key_by: none</c>'da null'dır.</summary>
    public CounterKey Key(string scope, PolicyContext context) =>
        new(scope, KeyBy == CounterKeyBy.None ? null : Partition(KeyBy, context));

    /// <summary>Bölümlü <paramref name="keyBy"/>'de isteğin önekli bölüm metni.</summary>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="keyBy"/> <see cref="CounterKeyBy.None"/>.</exception>
    internal static string Partition(CounterKeyBy keyBy, PolicyContext context) => keyBy switch
    {
        CounterKeyBy.ClientIp => ClientPartition(context.ClientIp),
        CounterKeyBy.Consumer => ConsumerPartition(PolicyRequestIdentity.Get(context.HttpContext)?.ConsumerId),
        _ => throw new ArgumentOutOfRangeException(nameof(keyBy)),
    };

    /// <summary>
    /// <c>ip:</c> önekli bölüm: istemcinin ağı (<see cref="ClientNetworks.Normalize"/>). IPv4 (eşlenmiş IPv6 dahil)
    /// adresin kendisi, diğer IPv6 /64 önekidir. Kendisine /64 atanmış istemci adres değiştirerek limiti atlatamaz ve
    /// anahtar seliyle deponun taşma bölümünü dolduramaz. Bilinmeyen istemci (<see cref="IPAddress.IPv6None"/>)
    /// <c>ip:::/64</c> bölümünü paylaşır.
    /// </summary>
    internal static string ClientPartition(IPAddress client)
    {
        var network = ClientNetworks.Normalize(client);
        return network.AddressFamily == AddressFamily.InterNetwork
            ? string.Create(CultureInfo.InvariantCulture, $"{ClientIpPrefix}{network}")
            : string.Create(CultureInfo.InvariantCulture, $"{ClientIpPrefix}{network}/64");
    }

    /// <summary>
    /// <c>consumer:</c> önekli bölüm: doğrulanmış tüketicinin id'si. Tüketici yoksa (kimliksiz istek ya da rotada
    /// kimlik politikası yok) <see cref="AnonymousConsumerPartition"/>.
    /// </summary>
    internal static string ConsumerPartition(string? consumerId) =>
        consumerId is null ? AnonymousConsumerPartition : string.Concat(ConsumerPrefix, consumerId);
}
