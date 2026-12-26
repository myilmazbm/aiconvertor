using System.Text.RegularExpressions;
using AiConvertor.Core.Configuration;

namespace AiConvertor.Gateway.Routing;

/// <summary>Rota tanımının yol sınıfı (FR-1.3). Eşleşmede sınıf, yol uzunluğundan önce gelir.</summary>
internal enum RouteKind
{
    /// <summary>Tam yol: hem kendi yolunun hem alt yollarının (en yakın üst yol, parent) adayıdır.</summary>
    Path,

    /// <summary>'*' atılmış, karakter bazlı önek.</summary>
    Prefix,

    /// <summary>Proxy'nin base path'i altındaki kalan kısma uygulanan çıpalı desen.</summary>
    Regex,

    /// <summary>Yalnız kendi tam yolunun adayıdır; alt yolları yakalamaz (K-040 (b)).</summary>
    Exact,
}

/// <summary>
/// Rota tablosunun tek girdisi. <paramref name="Path"/>, Path ve Exact türünde tam yol, Prefix türünde önek, Regex
/// türünde proxy'nin base path'idir. <paramref name="Pattern"/> yalnız Regex türünde doludur ve
/// <c>^(?:desen)$</c> biçiminde önceden derlenmiştir. Boş <paramref name="Methods"/> tüm metotlar demektir.
/// <see cref="Hosts"/> ve <see cref="Headers"/> isteğe bağlı seçim ölçütleridir (K-040 (d)); ikisi de VE ile birleşir.
/// </summary>
internal sealed record RouteDefinition<T>(
    RouteKind Kind,
    string Path,
    Regex? Pattern,
    IReadOnlyList<string> Methods,
    T Value) where T : class
{
    /// <summary>
    /// Host ölçütleri; biri uyarsa rota adaydır (VEYA). Boş liste ölçüt değildir. Biçim, doğrulanmış
    /// <c>client_route.hosts</c> biçimidir: tam ad ya da ilk veya son etiketi <c>*</c> olan ad.
    /// </summary>
    public IReadOnlyList<string> Hosts { get; init; } = [];

    /// <summary>
    /// Başlık ölçütleri; hepsi uymalıdır (VE). Boş liste ölçüt değildir. Başlık istekte tam bir kez bulunmalı ve değeri
    /// ordinal eşit olmalıdır.
    /// </summary>
    public IReadOnlyList<RouteHeaderMatch> Headers { get; init; } = [];
}
