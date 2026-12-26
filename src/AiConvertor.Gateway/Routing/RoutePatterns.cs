using System.Text.RegularExpressions;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Patterns;

namespace AiConvertor.Gateway.Routing;

/// <summary>Snapshot endpoint'lerinden rota tanımı üretir; regex'ler burada, istek yolunun dışında derlenir.</summary>
internal static class RoutePatterns
{
    /// <summary>
    /// <paramref name="endpoint"/> için rota tanımı üretir. Yol, sınıf ve desen metni <see cref="EndpointRoute"/>'tan
    /// gelir (K-040 (a)). Regex endpoint'inin deseni <c>^(?:desen)$</c> biçiminde derlenir ve base path'ten sonraki kalan
    /// kısma uygulanır. Tam desen metni önce <paramref name="compiled"/>'da, sonra <paramref name="reusable"/>'da aranır;
    /// varsa o örnek kullanılır ve derleme yapılmaz (K-020/K-021 eki, M9c planı ONAY-2). Desen derlenemezse
    /// <see cref="ArgumentException"/> fırlatılır.
    /// </summary>
    /// <param name="reusable">
    /// Etkin snapshot'ın tam desen metni → örnek sözlüğü (<see cref="Snapshots.CompiledSnapshot.RegexPatterns"/>; ordinal);
    /// yoksa null. Örnekler değişmez ve iş parçacığı güvenlidir: iki snapshot aynı örneği paylaşabilir.
    /// </param>
    /// <param name="compiled">
    /// Bu derlemenin tam desen metni → örnek sözlüğü (ordinal); yoksa null. Kullanılan örnek ona yazılır. Aynı metin bir
    /// derlemede böylece bir kez derlenir ve ek taban yolları aynı örneği taşır.
    /// </param>
    public static RouteDefinition<T> Create<T>(string basePath, ApiEndpoint endpoint, T value,
        IReadOnlyDictionary<string, Regex>? reusable = null, Dictionary<string, Regex>? compiled = null) where T : class
    {
        ArgumentNullException.ThrowIfNull(basePath);
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentNullException.ThrowIfNull(value);

        var route = EndpointRoute.Create(basePath, endpoint);

        // Rota tablosunun tanımadığı sınıf sessizce başka bir sınıfa düşmez (fail-closed).
        var kind = route.Kind switch
        {
            EndpointRouteKind.Path => RouteKind.Path,
            EndpointRouteKind.Prefix => RouteKind.Prefix,
            EndpointRouteKind.Regex => RouteKind.Regex,
            EndpointRouteKind.Exact => RouteKind.Exact,
            _ => throw new ArgumentOutOfRangeException(nameof(endpoint), "Endpoint route kind is not supported."),
        };

        // Anahtar yalnız tam desen metnidir: SafeRegex'in seçenekleri sabittir, başka girdi sonucu değiştirmez.
        Regex? pattern = null;
        if (route.Pattern is { } text && (compiled is null || !compiled.TryGetValue(text, out pattern)))
        {
            // Sarmalamayı kıran desenler ("a)|(b") snapshot doğrulamasında reddedilir (T-M1-03). Hata metni
            // sabittir ve deseni içermez.
            if ((reusable is null || !reusable.TryGetValue(text, out pattern))
                && !SafeRegex.TryCreate(text, out pattern, out var error))
            {
                throw new ArgumentException(error, nameof(endpoint));
            }

            compiled?.Add(text, pattern);
        }

        return new RouteDefinition<T>(kind, route.Path, pattern, endpoint.Methods, value);
    }
}
