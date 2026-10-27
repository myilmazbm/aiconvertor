using System.Text.RegularExpressions;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Patterns;

namespace AiConvertor.Gateway.Routing;

/// <summary>Snapshot endpoint'lerinden rota tanımı üretir; regex'ler burada, istek yolunun dışında derlenir.</summary>
internal static class RoutePatterns
{
    /// <summary>
    /// Proxy'nin base path'ini endpoint yoluyla birleştirir. Endpoint yolu "/" ise base path, base path "/" ise
    /// endpoint yolu döner; aksi halde ikisi art arda eklenir.
    /// </summary>
    public static string Join(string basePath, string endpointPath)
    {
        ArgumentNullException.ThrowIfNull(basePath);
        ArgumentNullException.ThrowIfNull(endpointPath);

        if (endpointPath is "/")
        {
            return basePath;
        }

        return basePath is "/" ? endpointPath : basePath + endpointPath;
    }

    /// <summary>
    /// <paramref name="endpoint"/> için rota tanımı üretir. '*' ile biten path endpoint'i önek, diğer path
    /// endpoint'leri tam yol olur. Regex endpoint'inin deseni <c>^(?:desen)$</c> biçiminde bir kez derlenir ve
    /// base path'ten sonraki kalan kısma uygulanır. Tam desen metni <paramref name="reusable"/>'da varsa o örnek
    /// kullanılır ve derleme yapılmaz (K-020/K-021 eki, M9c planı ONAY-2). Desen derlenemezse
    /// <see cref="ArgumentException"/> fırlatılır.
    /// </summary>
    /// <param name="reusable">
    /// Etkin snapshot'ın tam desen metni → örnek sözlüğü (<see cref="Snapshots.CompiledSnapshot.RegexPatterns"/>; ordinal);
    /// yoksa null. Örnekler değişmez ve iş parçacığı güvenlidir: iki snapshot aynı örneği paylaşabilir.
    /// </param>
    public static RouteDefinition<T> Create<T>(string basePath, ApiEndpoint endpoint, T value,
        IReadOnlyDictionary<string, Regex>? reusable = null) where T : class
    {
        ArgumentNullException.ThrowIfNull(basePath);
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentNullException.ThrowIfNull(value);

        if (endpoint.Match == PathMatchType.Regex)
        {
            // Anahtar yalnız tam desen metnidir: SafeRegex'in seçenekleri sabittir, başka girdi sonucu değiştirmez.
            var text = "^(?:" + endpoint.Path + ")$";
            if (reusable is null || !reusable.TryGetValue(text, out var pattern))
            {
                // Sarmalamayı kıran desenler ("a)|(b") snapshot doğrulamasında reddedilir (T-M1-03). Hata metni
                // sabittir ve deseni içermez.
                if (!SafeRegex.TryCreate(text, out pattern, out var error))
                {
                    throw new ArgumentException(error, nameof(endpoint));
                }
            }

            return new RouteDefinition<T>(RouteKind.Regex, basePath, pattern, endpoint.Methods, value);
        }

        var path = Join(basePath, endpoint.Path);
        return path.EndsWith('*')
            ? new RouteDefinition<T>(RouteKind.Prefix, path[..^1], null, endpoint.Methods, value)
            : new RouteDefinition<T>(RouteKind.Path, path, null, endpoint.Methods, value);
    }
}
