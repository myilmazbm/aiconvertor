using AiConvertor.Core.Outbound;

namespace AiConvertor.Core.Configuration;

// Giden istemci sertifikası ve yönlendirme (FR-2.7, K-041 "Sözleşme") ile bağlantı kapısı ve SSE sınırı (FR-2.7, FR-2.8,
// K-042 "Sözleşme") alanlarının kuralları; tablo docs/snapshot-bicimi.md "Kural → kod → Path". Origin kuralı çözülmüş
// değere uygulanır: "${" kalan öğe origin değildir.
public static partial class SnapshotValidator
{
    private const int MaxRedirectOriginCount = 16;
    private const int MaxConnectionLimit = 10000;
    private const int MaxPoolWaitTimeoutMs = 30000;
    private const int MaxStreamIdleTimeoutSeconds = 3600;

    // connection içinde truststore'dan sonra, tablo sırasıyla denetlenir.
    private static void ValidateIdentityAndRedirects(
        Upstream upstream, string path, KeystoreNames keystores, List<ConfigError> errors)
    {
        if (upstream.Connection is not { } connection)
        {
            return;
        }

        var connectionPath = path + ".connection";
        if (connection.ClientCertificate is { } keystore)
        {
            ValidateClientCertificate(
                keystore, upstream.Targets, connectionPath + ".client_certificate", keystores, errors);
        }

        if (connection.RedirectPreserveMethod is { } preserveMethod)
        {
            ValidateRedirectPreserveMethod(
                preserveMethod, connection, connectionPath + ".redirect_preserve_method", errors);
        }

        if (connection.RedirectOrigins is { } origins)
        {
            ValidateRedirectOrigins(origins, connection, upstream.Targets, connectionPath + ".redirect_origins", errors);
        }

        ValidateConnectionLimits(connection, connectionPath, errors);
    }

    // Sıra K-041'dir: ad, hedef şeması, EKU. Düz metin hedefe sertifika hiç sunulmazdı.
    private static void ValidateClientCertificate(
        string keystore, IReadOnlyList<Target> targets, string path, KeystoreNames keystores, List<ConfigError> errors)
    {
        if (!keystores.Defined.ContainsKey(keystore))
        {
            Add(errors, path, ConfigErrorCodes.UnknownKeystore,
                "client_certificate must name a keystore defined in environment.tls.keystores.");
        }
        else if (AllTargetsAreHttps(targets) == false)
        {
            Add(errors, path, ConfigErrorCodes.InvalidValue, "client_certificate requires https targets.");
        }
        else if (keystores.WithoutClientAuth.Contains(keystore))
        {
            Add(errors, path, ConfigErrorCodes.InvalidCertificate,
                "The client certificate's extended key usage must include client authentication.");
        }
    }

    // false bugünkü yönlendirmedir ve hiçbir ön koşul istemez.
    private static void ValidateRedirectPreserveMethod(
        bool preserveMethod, ConnectionSettings connection, string path, List<ConfigError> errors)
    {
        if (preserveMethod && connection.HttpVersion != BackendHttpVersion.Http1)
        {
            Add(errors, path, ConfigErrorCodes.InvalidValue, "redirect_preserve_method requires http_version http1.");
        }
        else if (preserveMethod && connection.MaxRedirects is not >= 1)
        {
            Add(errors, path, ConfigErrorCodes.InvalidValue,
                "redirect_preserve_method requires max_redirects of at least 1.");
        }
    }

    private static void ValidateRedirectOrigins(
        IReadOnlyList<string> origins, ConnectionSettings connection, IReadOnlyList<Target> targets, string path,
        List<ConfigError> errors)
    {
        if (origins.Count is 0 or > MaxRedirectOriginCount)
        {
            Add(errors, path, ConfigErrorCodes.OutOfRange, "Redirect origins must have 1 to 16 entries.");
        }
        else if (connection.MaxRedirects is not >= 1)
        {
            Add(errors, path, ConfigErrorCodes.InvalidValue, "redirect_origins requires max_redirects of at least 1.");
        }
        else if (connection.ClientCertificate is not null)
        {
            // İstemci kimliği başka bir origin'e sunulmaz.
            Add(errors, path, ConfigErrorCodes.InvalidValue,
                "redirect_origins cannot be combined with client_certificate.");
        }
        else
        {
            ValidateOriginItems(origins, AllTargetsAreHttps(targets) == true, path, errors);
        }
    }

    // httpsOnly: bütün hedefler https iken "http://" origin izlenmeyecek bir yönlendirmeyi (https → http) vaat ederdi.
    private static void ValidateOriginItems(
        IReadOnlyList<string> origins, bool httpsOnly, string path, List<ConfigError> errors)
    {
        var seen = new HashSet<OutboundOriginSet.Origin>();
        for (var k = 0; k < origins.Count; k++)
        {
            if (!OutboundOriginSet.TryParse(origins[k], out var origin))
            {
                Add(errors, Item(path, k), ConfigErrorCodes.InvalidUrl,
                    "Origin must be http(s)://host[:port] without user info, path, query or fragment.");
            }
            else if (httpsOnly && !origin.IsHttps)
            {
                Add(errors, Item(path, k), ConfigErrorCodes.InvalidValue,
                    "Origin must be https when all targets are https.");
            }
            else if (!seen.Add(origin))
            {
                Add(errors, Item(path, k), ConfigErrorCodes.InvalidValue, "Origin must not repeat.");
            }
        }
    }

    // K-042 (i), (j). Kapı bağlantı kullanan istekleri sayar; http2 tek bağlantıda çok istek taşır ve auto http2'ye
    // geçebilir. Bu yüzden sınır yalnız yazılmış http1 ile anlamlıdır. Bekleme süresi kapı yokken hiçbir şeyi sınırlamazdı.
    private static void ValidateConnectionLimits(ConnectionSettings connection, string path, List<ConfigError> errors)
    {
        ValidateLimit(connection.MaxConnections, MaxConnectionLimit, path + ".max_connections",
            "Max connections must be between 1 and 10000.",
            connection.HttpVersion == BackendHttpVersion.Http1 ? null : "max_connections requires http_version http1.",
            errors);

        ValidateLimit(connection.PoolWaitTimeoutMs, MaxPoolWaitTimeoutMs, path + ".pool_wait_timeout_ms",
            "Pool wait timeout must be between 1 and 30000 milliseconds.",
            connection.MaxConnections is null ? "pool_wait_timeout_ms requires max_connections." : null, errors);

        ValidateLimit(connection.StreamIdleTimeoutSeconds, MaxStreamIdleTimeoutSeconds,
            path + ".stream_idle_timeout_seconds", "Stream idle timeout must be between 1 and 3600 seconds.",
            combinationError: null, errors);
    }

    // Önce aralık (1–max), sonra birleşim; tek hata.
    private static void ValidateLimit(
        int? value, int max, string path, string rangeMessage, string? combinationError, List<ConfigError> errors)
    {
        if (value is not null && ValidateRange(value, 1, max, path, rangeMessage, errors)
            && combinationError is not null)
        {
            Add(errors, path, ConfigErrorCodes.InvalidValue, combinationError);
        }
    }

    // Hedef sayısı ya da bir hedef URL'si hatalıysa null: o alan raporlanmıştır ve https kuralları ikinci hata üretmez.
    private static bool? AllTargetsAreHttps(IReadOnlyList<Target> targets) =>
        IsValidTargetCount(targets) && targets.All(t => IsValidUrl(t.Url)) ? targets.All(t => IsHttps(t.Url)) : null;
}
