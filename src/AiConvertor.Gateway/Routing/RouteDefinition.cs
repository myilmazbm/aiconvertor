using System.Text.RegularExpressions;

namespace AiConvertor.Gateway.Routing;

/// <summary>Rota tanımının yol sınıfı (FR-1.3). Eşleşmede sınıf, yol uzunluğundan önce gelir.</summary>
internal enum RouteKind
{
    /// <summary>Tam yol: hem exact hem en yakın üst yol (parent) adayıdır.</summary>
    Path,

    /// <summary>'*' atılmış, karakter bazlı önek.</summary>
    Prefix,

    /// <summary>Proxy'nin base path'i altındaki kalan kısma uygulanan çıpalı desen.</summary>
    Regex,
}

/// <summary>
/// Rota tablosunun tek girdisi. <paramref name="Path"/>, Path türünde tam yol, Prefix türünde önek, Regex türünde
/// proxy'nin base path'idir. <paramref name="Pattern"/> yalnız Regex türünde doludur ve
/// <c>^(?:desen)$</c> biçiminde önceden derlenmiştir. Boş <paramref name="Methods"/> tüm metotlar demektir.
/// </summary>
internal sealed record RouteDefinition<T>(
    RouteKind Kind,
    string Path,
    Regex? Pattern,
    IReadOnlyList<string> Methods,
    T Value) where T : class;
