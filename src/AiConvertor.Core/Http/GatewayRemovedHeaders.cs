namespace AiConvertor.Core.Http;

/// <summary>
/// Gateway'in backend isteğinden sildiği istemci kaynaklı başlıkların tek listesi (FR-4.7, G-12, 2G-3). Gateway'in istemci
/// IP sözleşmesi yalnız <c>X-Forwarded-For</c>'dur: alternatif IP başlıklarına bakan backend, FR-4.7'nin çözdüğü adresi
/// atlayıp sahte IP'ye güvenebilirdi. Yol ve metot geçersiz kılan başlıklar backend'in, gateway'in rota ve politika
/// kararından farklı bir yolu ya da metodu işlemesine yol açar.
/// </summary>
/// <remarks>
/// Gateway'in silme kuralı ve header-transform'un yasak ad listesi bu listeyi kapsar; adlar bu yüzden iki modülde ayrışmaz.
/// Karşılaştırma büyük/küçük harf duyarsız ve ordinaldir. <c>X-Forwarded-</c> önekli adlar ve <c>_</c> içeren eşdeğerler
/// ayrı kurallardır ve listede yoktur. Liste salt okunurdur.
/// </remarks>
public static class GatewayRemovedHeaders
{
    /// <summary>Silinen başlık adları: <c>Forwarded</c>, alternatif IP, yol ve metot geçersiz kılan başlıklar.</summary>
    public static IReadOnlyList<string> Names { get; } = Array.AsReadOnly<string>(
    [
        "Forwarded", "X-Real-IP", "True-Client-IP", "X-Client-IP", "X-Original-For", "Client-IP", "X-Cluster-Client-IP",
        "CF-Connecting-IP", "Fastly-Client-IP", "X-Originating-IP", "X-Remote-IP", "X-Remote-Addr", "Forwarded-For",
        "X-Forwarded", "X-Original-URL", "X-Rewrite-URL", "X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override",
    ]);
}
