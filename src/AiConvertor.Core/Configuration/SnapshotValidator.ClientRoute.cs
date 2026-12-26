using System.Collections.Frozen;
using AiConvertor.Core.Http;

namespace AiConvertor.Core.Configuration;

// Client Route kuralları (FR-1.3, K-040 (c), (d) ve sözleşme tablosu); biçimler docs/snapshot-bicimi.md "Client Route".
// Host kuralı çözülmüş değere uygulanır: "${" kalan değer host değildir. Taslakta bu hatayı kontrol düzlemi erteler.
public static partial class SnapshotValidator
{
    private const int MaxRoutePathCount = 8;
    private const int MaxRouteHostCount = 16;
    private const int MaxRouteHostLength = 253;
    private const int MaxRouteHeaderCount = 8;
    private const int MaxRouteHeaderNameLength = 128;
    private const int MaxRouteHeaderValueLength = 256;

    // Bağlantı ve çerçeveleme başlıkları istekten önce tüketilir, kimlik başlıkları secret taşır. Gateway'in sildiği
    // başlıklar istemcinin sahte IP, yol ve metot bildirimleridir: rota kararı onlara bağlanamaz.
    private static readonly FrozenSet<string> ForbiddenRouteHeaders = new[]
    {
        "Host", "Connection", "Keep-Alive", "Proxy-Connection", "TE", "Trailer", "Transfer-Encoding", "Upgrade",
        "Content-Length", "Authorization", "Proxy-Authorization", "Cookie",
    }.Concat(GatewayRemovedHeaders.Names).ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static void ValidateClientRoute(
        ClientRouteSettings? clientRoute, string basePath, string path, List<ConfigError> errors)
    {
        if (clientRoute is null)
        {
            return;
        }

        ValidateRoutePaths(clientRoute.Paths, basePath, path + ".paths", errors);
        ValidateRouteHosts(clientRoute.Hosts, path + ".hosts", errors);
        ValidateRouteHeaders(clientRoute.Headers, path + ".headers", errors);
    }

    // Yineleme kümesi taban yoluyla başlar: aynı taban yolu iki kez yazılırsa her endpoint'in rotası da iki kez kurulurdu.
    private static void ValidateRoutePaths(
        IReadOnlyList<string> paths, string basePath, string path, List<ConfigError> errors)
    {
        if (paths.Count > MaxRoutePathCount)
        {
            Add(errors, path, ConfigErrorCodes.OutOfRange, "List must have at most 8 entries.");
            return;
        }

        var seen = new HashSet<string>(StringComparer.Ordinal) { basePath };
        for (var k = 0; k < paths.Count; k++)
        {
            if (!IsValidBasePath(paths[k]))
            {
                Add(errors, Item(path, k), ConfigErrorCodes.InvalidPath,
                    "Path must start with '/', must not end with '/' unless it is the root and must not contain " +
                    "'*', '?', '#', '//', whitespace or control characters.");
            }
            else if (ReservedPaths.IsReserved(paths[k]))
            {
                Add(errors, Item(path, k), ConfigErrorCodes.ReservedPath, ReservedPathMessage);
            }
            else if (!seen.Add(paths[k]))
            {
                Add(errors, Item(path, k), ConfigErrorCodes.InvalidValue,
                    "Path must not repeat the base path or an earlier path.");
            }
        }
    }

    private static void ValidateRouteHosts(IReadOnlyList<string> hosts, string path, List<ConfigError> errors)
    {
        if (hosts.Count > MaxRouteHostCount)
        {
            Add(errors, path, ConfigErrorCodes.OutOfRange, "List must have at most 16 entries.");
            return;
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var k = 0; k < hosts.Count; k++)
        {
            if (!IsRouteHost(hosts[k]))
            {
                Add(errors, Item(path, k), ConfigErrorCodes.InvalidValue,
                    "Host must be a DNS name, an IPv4 address or a bracketed IPv6 address of at most 253 characters " +
                    "without a port; '*' may only replace the whole first or last label of a DNS name.");
            }
            else if (!seen.Add(hosts[k]))
            {
                Add(errors, Item(path, k), ConfigErrorCodes.InvalidValue, "Host must not repeat.");
            }
        }
    }

    private static void ValidateRouteHeaders(
        IReadOnlyList<RouteHeaderMatch> headers, string path, List<ConfigError> errors)
    {
        if (headers.Count > MaxRouteHeaderCount)
        {
            Add(errors, path, ConfigErrorCodes.OutOfRange, "List must have at most 8 entries.");
            return;
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var k = 0; k < headers.Count; k++)
        {
            var (name, value) = (headers[k].Name, headers[k].Value);
            var namePath = Item(path, k) + ".name";
            if (name.Length > MaxRouteHeaderNameLength || !HttpGrammar.IsToken(name))
            {
                Add(errors, namePath, ConfigErrorCodes.InvalidValue,
                    "Header name must be an RFC 9110 token of 1 to 128 characters.");
            }
            else if (IsForbiddenRouteHeader(name))
            {
                Add(errors, namePath, ConfigErrorCodes.ForbiddenHeader, "Header cannot be used as a route criterion.");
            }
            else if (!seen.Add(name))
            {
                Add(errors, namePath, ConfigErrorCodes.InvalidValue, "Header name must not repeat.");
            }

            var valuePath = Item(path, k) + ".value";
            if (value.Contains("${", StringComparison.Ordinal))
            {
                Add(errors, valuePath, ConfigErrorCodes.InvalidVariable, "Variables are not allowed in header values.");
            }
            else if (!IsRouteHeaderValue(value))
            {
                Add(errors, valuePath, ConfigErrorCodes.InvalidValue,
                    "Header value must be 1-256 characters of HTAB or 0x20-0x7E and must not start or end with whitespace.");
            }
        }
    }

    // Bir "*" tek bir tam etiketin yerine geçer. Kalan etiketlerin hepsi rakamsa desen IP adresi gibi okunur ("10.0.0.*"),
    // ama joker IP adresine uymaz: böyle bir ölçüt hiçbir isteği eşlemezdi.
    private static bool IsRouteHost(string host)
    {
        if (host.Length is 0 or > MaxRouteHostLength)
        {
            return false;
        }

        if (!host.Contains('*', StringComparison.Ordinal))
        {
            return host[0] == '[' ? host[^1] == ']' && IsHostAndPort(host) : IsHostName(host);
        }

        var labels = host.StartsWith("*.", StringComparison.Ordinal) ? host.AsSpan(2)
            : host.EndsWith(".*", StringComparison.Ordinal) ? host.AsSpan(0, host.Length - 2)
            : [];
        return labels.ContainsAnyExcept(IPv4Chars) && IsHostName(labels);
    }

    // CGI, WSGI ve PHP '_' ile '-' karakterlerini aynı değişkene eşler; "X_Forwarded_For" de yasaktır.
    private static bool IsForbiddenRouteHeader(string name)
    {
        var normalized = name.Replace('_', '-');
        return normalized.StartsWith("X-Forwarded-", StringComparison.OrdinalIgnoreCase)
            || ForbiddenRouteHeaders.Contains(normalized);
    }

    // Sunucu alan değerinin iki ucundaki boşluğu atar; boşlukla başlayan ya da biten ölçüt hiçbir isteğe uymazdı.
    private static bool IsRouteHeaderValue(string value) =>
        value.Length is >= 1 and <= MaxRouteHeaderValueLength
        && HttpGrammar.IsFieldValue(value)
        && value[0] is not (' ' or '\t')
        && value[^1] is not (' ' or '\t');
}
