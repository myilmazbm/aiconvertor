using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using System.Text.Json;

namespace AiConvertor.Core.Configuration;

/// <summary>
/// Snapshot'taki <c>${NAME}</c> başvurularını yükleme anında, yalnız değişkene izin verilen alanlarda çözer (MR-4,
/// MR-12). Kurallar docs/snapshot-bicimi.md "Değişkenler" bölümündedir. Çözüm doğrulamadan önce yapılır.
/// </summary>
public static class VariableResolver
{
    // Mesajlar sabittir: değişken adı ya da çözülmüş değer (secret olabilir) hata yoluyla loga sızmaz.
    private const string UndefinedMessage = "Variable is not defined.";
    private const string InvalidMessage =
        "Variable reference must be ${NAME} with NAME of 1-64 characters A-Z, 0-9 or '_' not starting with a digit; " +
        "write $${ for a literal ${.";
    private const string LimitMessage = "Variable substitution must add at most 16777216 characters to the snapshot.";

    // Çözüm doğrulamadan önce yapılır; değer uzunluğu sınırı henüz uygulanmamıştır. Çok sayıda başvuru bellek
    // tüketip süreci düşürmesin diye snapshot başına eklenen toplam karakter, dosya sınırı (16 MiB) düzeyinde tutulur.
    internal const int MaxSubstitutedCharacters = 16 * 1024 * 1024;

    private const int MaxSegmentLength = 64;

    private static readonly SearchValues<char> SegmentChars =
        SearchValues.Create("-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz");

    /// <summary>
    /// Başvuruları çözer. Hata varsa <paramref name="resolved"/> null'dır ve <paramref name="errors"/> belge sırasıyla
    /// alan başına en çok bir hata taşır. Hiç başvuru ya da kaçış yoksa girdinin aynı örneği döner. Yerine konan
    /// değerlerin toplamı 16 Mi karakteri aşarsa aşan alanda <c>out_of_range</c> raporlanır ve çözüm orada durur.
    /// </summary>
    public static bool TryResolve(
        ConfigSnapshot snapshot,
        [NotNullWhen(true)] out ConfigSnapshot? resolved,
        out IReadOnlyList<ConfigError> errors)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var resolver = new Resolver(snapshot.Variables);
        var policies = resolver.Policies(snapshot.Policies, "$.policies");
        var proxies = Map(snapshot.Proxies, "$.proxies", resolver.Proxy);
        errors = resolver.Errors;
        if (resolver.Errors.Count > 0)
        {
            resolved = null;
            return false;
        }

        resolved = ReferenceEquals(policies, snapshot.Policies) && ReferenceEquals(proxies, snapshot.Proxies)
            ? snapshot
            : snapshot with { Policies = policies, Proxies = proxies };
        return true;
    }

    /// <summary>
    /// Snapshot'ın başvurduğu değişken adlarını çözmeden toplar. Çözümün taradığı alanlar ve soldan sağa tek geçiş
    /// kuralı aynıdır: <c>client_route.hosts</c>, politika config'lerinin dize değerleri (her derinlikte), hedef URL'leri
    /// ve <c>connection.redirect_origins</c>; <c>$${</c> kaçışı başvuru değildir. Bozuk başvurular yok sayılır (onları
    /// çözüm raporlar); bütçe sınırı uygulanmaz. Ayrıca her keystore'un <c>private_key</c>'inin ve her proxy'nin
    /// <c>sticky_session.signing_key</c>'inin şekli geçerli başvurusunun adı eklenir: bu alanlar yerinde çözülmez,
    /// değerlerini Gateway <c>variables</c>'tan okur (K-031 (b), K-042 (h)). Sonuç ordinal bir kümedir. Kontrol düzlemi
    /// snapshot'a yalnız bu değişkenleri koyar (MR-15).
    /// </summary>
    public static IReadOnlySet<string> CollectReferences(ConfigSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var names = new HashSet<string>(StringComparer.Ordinal);
        if (snapshot.Environment.Tls is { } tls)
        {
            foreach (var keystore in tls.Keystores.Values)
            {
                if (SecretReferences.TryParseReference(keystore.PrivateKey, out var name))
                {
                    names.Add(name);
                }
            }
        }

        CollectPolicies(snapshot.Policies, names);
        foreach (var proxy in snapshot.Proxies)
        {
            foreach (var host in proxy.ClientRoute?.Hosts ?? [])
            {
                CollectText(host, names);
            }

            foreach (var endpoint in proxy.Endpoints)
            {
                CollectPolicies(endpoint.Policies, names);
            }

            foreach (var target in proxy.Upstream.Targets)
            {
                CollectText(target.Url, names);
            }

            foreach (var origin in proxy.Upstream.Connection?.RedirectOrigins ?? [])
            {
                CollectText(origin, names);
            }

            if (SecretReferences.TryParseReference(proxy.Upstream.StickySession?.SigningKey, out var signingKey))
            {
                names.Add(signingKey);
            }

            CollectPolicies(proxy.Policies, names);
        }

        return names;
    }

    private static void CollectPolicies(IReadOnlyList<PolicyDefinition> policies, HashSet<string> names)
    {
        foreach (var policy in policies)
        {
            CollectConfig(policy.Config, names);
        }
    }

    // Yalnız dize değerleri taranır; özellik adları çözümde de çözülmez.
    private static void CollectConfig(JsonElement element, HashSet<string> names)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                CollectText(element.GetString()!, names);
                break;
            case JsonValueKind.Object:
                foreach (var property in element.EnumerateObject())
                {
                    CollectConfig(property.Value, names);
                }

                break;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    CollectConfig(item, names);
                }

                break;
        }
    }

    // Substitute'un tarama kuralı. Bozuk başvuruda çözüm alanı orada reddeder; tarama da o alanda durur.
    private static void CollectText(string text, HashSet<string> names)
    {
        var i = 0;
        while ((i = text.IndexOf('$', i)) >= 0)
        {
            var rest = text.AsSpan(i);
            if (rest.StartsWith("$${", StringComparison.Ordinal))
            {
                i += 3;
            }
            else if (rest.StartsWith("${", StringComparison.Ordinal))
            {
                var close = text.IndexOf('}', i + 2);
                var name = close < 0 ? "" : text[(i + 2)..close];
                if (!SnapshotValidator.IsVariableName(name))
                {
                    return;
                }

                names.Add(name);
                i = close + 1;
            }
            else
            {
                i++;
            }
        }
    }

    // Öğeleri sırayla dönüştürür; hiçbiri değişmezse aynı liste döner (değişmeyen kayıtlar yeniden kullanılır).
    private static IReadOnlyList<T> Map<T>(IReadOnlyList<T> items, string path, Func<T, string, T> map)
        where T : class
    {
        T[]? copy = null;
        for (var i = 0; i < items.Count; i++)
        {
            var item = map(items[i], SnapshotValidator.Item(path, i));
            if (!ReferenceEquals(item, items[i]))
            {
                copy ??= [.. items];
                copy[i] = item;
            }
        }

        return copy ?? items;
    }

    // Soldan sağa tek geçiş: yerine konan değer yeniden taranmaz. Hata varsa metindeki ilk sorunun kodu döner.
    // Başvuru ya da kaçış yoksa sonuç girdinin aynı örneğidir. Değer eklenmeden önce kalan bütçe denetlenir; böylece
    // sınır aşılınca tampon büyümeden erken dönülür.
    private static string? Substitute(
        string text, IReadOnlyDictionary<string, string> variables, ref int budget, out string result)
    {
        result = text;
        StringBuilder? builder = null;
        var copied = 0;
        var i = 0;
        while ((i = text.IndexOf('$', i)) >= 0)
        {
            var rest = text.AsSpan(i);
            if (rest.StartsWith("$${", StringComparison.Ordinal))
            {
                (builder ??= new(text.Length)).Append(text, copied, i - copied).Append("${");
                copied = i += 3;
            }
            else if (rest.StartsWith("${", StringComparison.Ordinal))
            {
                var close = text.IndexOf('}', i + 2);
                var name = close < 0 ? "" : text[(i + 2)..close];
                if (!SnapshotValidator.IsVariableName(name))
                {
                    return ConfigErrorCodes.InvalidVariable;
                }

                if (!variables.TryGetValue(name, out var value))
                {
                    return ConfigErrorCodes.UndefinedVariable;
                }

                if (value.Length > budget)
                {
                    return ConfigErrorCodes.OutOfRange;
                }

                budget -= value.Length;
                (builder ??= new(text.Length)).Append(text, copied, i - copied).Append(value);
                copied = i = close + 1;
            }
            else
            {
                i++;
            }
        }

        if (builder is not null)
        {
            result = builder.Append(text, copied, text.Length - copied).ToString();
        }

        return null;
    }

    // Özellik adı kullanıcı denetimindedir; güvenli olmayan ad yola girmez, yol üst nesnede kesilir.
    private static bool IsSafeSegment(string name) =>
        name.Length is >= 1 and <= MaxSegmentLength && !name.AsSpan().ContainsAnyExcept(SegmentChars);

    private sealed class Resolver(IReadOnlyDictionary<string, string> variables)
    {
        private int _budget = MaxSubstitutedCharacters;

        // Bütçe aşılınca çözüm durur: kalan alanlar taranmaz, tek hata raporlanır.
        private bool _exhausted;

        public List<ConfigError> Errors { get; } = [];

        public IReadOnlyList<PolicyDefinition> Policies(IReadOnlyList<PolicyDefinition> policies, string path) =>
            Map(policies, path, (policy, itemPath) =>
                Config(policy.Config, itemPath + ".config") is { } config ? policy with { Config = config } : policy);

        // Belge sırası: client_route.hosts, endpoint'ler (her birinde politikalar), hedef URL'leri,
        // connection.redirect_origins, proxy politikaları.
        public ApiProxy Proxy(ApiProxy proxy, string path)
        {
            var clientRoute = ClientRoute(proxy.ClientRoute, path + ".client_route.hosts");
            var endpoints = Map(proxy.Endpoints, path + ".endpoints", (endpoint, itemPath) =>
                Policies(endpoint.Policies, itemPath + ".policies") is var list && !ReferenceEquals(list, endpoint.Policies)
                    ? endpoint with { Policies = list }
                    : endpoint);
            var targets = Map(proxy.Upstream.Targets, path + ".upstream.targets", (target, itemPath) =>
                Field(target.Url, itemPath + ".url") is var url && !ReferenceEquals(url, target.Url)
                    ? target with { Url = url }
                    : target);
            var connection = Connection(proxy.Upstream.Connection, path + ".upstream.connection.redirect_origins");
            var policies = Policies(proxy.Policies, path + ".policies");
            var upstream = ReferenceEquals(targets, proxy.Upstream.Targets)
                && ReferenceEquals(connection, proxy.Upstream.Connection)
                    ? proxy.Upstream
                    : proxy.Upstream with { Targets = targets, Connection = connection };
            return ReferenceEquals(clientRoute, proxy.ClientRoute) && ReferenceEquals(endpoints, proxy.Endpoints)
                && ReferenceEquals(upstream, proxy.Upstream) && ReferenceEquals(policies, proxy.Policies)
                    ? proxy
                    : proxy with { ClientRoute = clientRoute, Endpoints = endpoints, Upstream = upstream, Policies = policies };
        }

        // Client Route'un yalnız host'ları çözülür (K-040 (d)); öteki alanlarında "${" düz metindir ya da reddedilir.
        private ClientRouteSettings? ClientRoute(ClientRouteSettings? clientRoute, string hostsPath) =>
            clientRoute is not null
            && Map(clientRoute.Hosts, hostsPath, Field) is var hosts && !ReferenceEquals(hosts, clientRoute.Hosts)
                ? clientRoute with { Hosts = hosts }
                : clientRoute;

        // Bağlantının yalnız origin listesi çözülür; client_certificate bir addır ve "${" onda bilinmeyen ad demektir
        // (K-041).
        private ConnectionSettings? Connection(ConnectionSettings? connection, string originsPath) =>
            connection?.RedirectOrigins is { } written
            && Map(written, originsPath, Field) is var origins && !ReferenceEquals(origins, written)
                ? connection with { RedirectOrigins = origins }
                : connection;

        // Dize değerleri JSON olarak yeniden kaçışlanır; değer config'in yapısını değiştiremez. Özellik adları, sıra ve
        // sayıların ham metni (1.50) korunur. Değişmeyen ya da hatalı config için null döner ve config olduğu gibi kalır.
        private JsonElement? Config(JsonElement config, string path)
        {
            if (_exhausted)
            {
                return null;
            }

            var errorCount = Errors.Count;
            var buffer = new ArrayBufferWriter<byte>();
            bool changed;
            using (var writer = new Utf8JsonWriter(buffer))
            {
                changed = Write(config, path, truncated: false, writer);
            }

            if (!changed || Errors.Count > errorCount)
            {
                return null;
            }

            using var document = JsonDocument.Parse(buffer.WrittenMemory);
            return document.RootElement.Clone();
        }

        // Yalnız dize değerleri çözülür; özellik adları çözülmez.
        private bool Write(JsonElement element, string path, bool truncated, Utf8JsonWriter writer)
        {
            var changed = false;
            switch (element.ValueKind)
            {
                case JsonValueKind.String:
                    var text = element.GetString()!;
                    var value = Field(text, path);
                    changed = !ReferenceEquals(value, text);
                    writer.WriteStringValue(value);
                    break;
                case JsonValueKind.Object:
                    writer.WriteStartObject();
                    foreach (var property in element.EnumerateObject())
                    {
                        var cut = truncated || !IsSafeSegment(property.Name);
                        writer.WritePropertyName(property.Name);
                        changed |= Write(property.Value, cut ? path : path + "." + property.Name, cut, writer);
                    }

                    writer.WriteEndObject();
                    break;
                case JsonValueKind.Array:
                    writer.WriteStartArray();
                    var index = 0;
                    foreach (var item in element.EnumerateArray())
                    {
                        changed |= Write(item, truncated ? path : SnapshotValidator.Item(path, index++), truncated, writer);
                    }

                    writer.WriteEndArray();
                    break;
                default:
                    element.WriteTo(writer);
                    break;
            }

            return changed;
        }

        // Değişkene izin verilen tek dize alanı; alan başına tek hata.
        private string Field(string text, string path)
        {
            if (_exhausted)
            {
                return text;
            }

            var code = Substitute(text, variables, ref _budget, out var result);
            if (code is not null)
            {
                _exhausted = code == ConfigErrorCodes.OutOfRange;
                Errors.Add(new ConfigError(path, code, code switch
                {
                    ConfigErrorCodes.UndefinedVariable => UndefinedMessage,
                    ConfigErrorCodes.OutOfRange => LimitMessage,
                    _ => InvalidMessage,
                }));
            }

            return result;
        }
    }
}
