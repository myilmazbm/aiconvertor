using System.Buffers;

namespace AiConvertor.Core.Configuration;

// Sticky session kuralları (FR-2.3, K-042 (a), (h) ve "Sözleşme"); tablo docs/snapshot-bicimi.md "Kural → kod → Path".
// signing_key'in şekil kuralı çözülmemiş ve çözülmüş snapshot'ta aynı sonucu verir: alan yerinde çözülmez. Hedef sayısı
// kuralı çözülmüş URL'lere bağlıdır; bu yüzden dağıtımda yeniden denetlenir. Değişkenin varlığı ve değerinin uzunluğu
// StickySigningKeyCheck'tedir.
public static partial class SnapshotValidator
{
    private const int MaxCookieNameLength = 64;
    private const int MinStickyTtlSeconds = 60;
    private const int MaxStickyTtlSeconds = 86400;

    private static readonly SearchValues<char> CookieNameChars =
        SearchValues.Create("-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz");

    // Sıra yazım sırasıdır: nesnenin kendi kuralı, sonra alanları.
    private static void ValidateStickySession(Upstream upstream, string path, List<ConfigError> errors)
    {
        if (upstream.StickySession is not { } sticky)
        {
            return;
        }

        // Bağlılık yalnız primary hedefler arasındadır; tek hedefte seçim yoktur. Hedef sayısı hatalıysa o alan
        // raporlanmıştır ve ikinci bir hata üretilmez.
        var errorCount = errors.Count;
        if (IsValidTargetCount(upstream.Targets)
            && CountDistinctTargets(upstream.Targets, primaryOnly: true) < MinDistinctTargets)
        {
            Add(errors, path, ConfigErrorCodes.InsufficientTargets,
                "Sticky session requires at least two distinct primary targets.");
        }

        // Adres karması ağırlıkları bilmez; ağırlıklar sessizce yok sayılırdı.
        if (sticky.Type is StickySessionType.IpHash or StickySessionType.Hybrid
            && upstream.LoadBalancing == LoadBalancingAlgorithm.Weighted)
        {
            Add(errors, path + ".type", ConfigErrorCodes.InvalidValue,
                "Types ip_hash and hybrid cannot be combined with weighted load balancing.");
        }

        ValidateStickyCookie(sticky, path, errors);

        // Üç türün de davranışı vardır; ret yalnız kodla kurulmuş tanımsız tür içindir (fail-closed). Alan hatası varken
        // yazılmaz.
        RejectUnsupported(errors.Count == errorCount && !IsStickyTypeSupported(sticky.Type), path, errors);
    }

    // ip_hash çerez yazmaz: çerez alanları onda yanlış anlaşılmış bir yapılandırmadır.
    private static void ValidateStickyCookie(StickySessionSettings sticky, string path, List<ConfigError> errors)
    {
        var writesCookie = sticky.Type != StickySessionType.IpHash;
        if (sticky.CookieName is { } name && !(writesCookie && IsStickyCookieName(name)))
        {
            Add(errors, path + ".cookie_name", ConfigErrorCodes.InvalidValue, writesCookie
                ? "Cookie name must be 1-64 characters of A-Z, a-z, 0-9, '.', '_' or '-' and must not start with '__'."
                : "cookie_name is not allowed with type ip_hash.");
        }

        var ttlPath = path + ".ttl_seconds";
        if (ValidateRange(sticky.TtlSeconds, MinStickyTtlSeconds, MaxStickyTtlSeconds, ttlPath,
                "Sticky session TTL must be between 60 and 86400 seconds.", errors)
            && !writesCookie)
        {
            RejectIfSet(sticky.TtlSeconds, ttlPath, "ttl_seconds is not allowed with type ip_hash.", errors);
        }

        // Mesaj değeri taşımaz: düz metin yazılmış anahtar hata yoluyla yanıta ya da loga sızmaz.
        if (writesCookie && !SecretReferences.TryParseReference(sticky.SigningKey, out _))
        {
            Add(errors, path + ".signing_key", ConfigErrorCodes.InvalidValue,
                "signing_key must be a single ${NAME} variable reference.");
        }
        else if (!writesCookie && sticky.SigningKey is not null)
        {
            Add(errors, path + ".signing_key", ConfigErrorCodes.InvalidValue,
                "signing_key is not allowed with type ip_hash.");
        }
    }

    // "__Host-" ve "__Secure-" önekleri tarayıcıda Path ya da Secure zorunluluğu getirir; ürünün öznitelikleri onlara uymaz.
    private static bool IsStickyCookieName(string name) =>
        name.Length is >= 1 and <= MaxCookieNameLength
        && !name.AsSpan().ContainsAnyExcept(CookieNameChars)
        && !name.StartsWith("__", StringComparison.Ordinal);

    private static bool IsStickyTypeSupported(StickySessionType type) =>
        type is StickySessionType.Cookie or StickySessionType.IpHash or StickySessionType.Hybrid;
}
