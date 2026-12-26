using Microsoft.AspNetCore.Http;
using Yarp.ReverseProxy.Forwarder;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// Backend adresinin tek kurucusu (K-042 (m)). Ham yol ve kodlanmış sorgu yoksa adres olağan yoldan kurulur ve
/// <see cref="Uri"/> onu normalleştirir. Biri varsa adres normalleştirmeyen kiple kurulur; o kipte .NET ne kodlar ne de
/// nokta segmentini çözer. Çağıran bu yüzden yalnız <see cref="RawRequestPath"/>'in ve <see cref="QueryEncoding"/>'in
/// verdiği metni verir.
/// </summary>
internal static class UpstreamRequestUri
{
    private static readonly UriCreationOptions NonNormalized =
        new() { DangerousDisablePathAndQueryCanonicalization = true };

    /// <summary>Denemenin backend adresini kurar.</summary>
    /// <param name="destinationPrefix">Seçilen hedefin URL'si.</param>
    /// <param name="upstreamPath">Taban yolu atılmış çözülmüş yol; <paramref name="rawUpstreamPath"/> varsa okunmaz.</param>
    /// <param name="rawUpstreamPath">Bayt eşit iletilecek yol: boş ya da <c>/</c> ile başlar. Null, ham yol yok demektir.</param>
    /// <param name="query">İstemcinin sorgusu; <paramref name="encodedQuery"/> varsa okunmaz.</param>
    /// <param name="encodedQuery">
    /// Bayt eşit iletilecek sorgu: boş ya da <c>?</c> ile başlar. Null, bugünkü sorgu iletimi demektir.
    /// </param>
    internal static Uri Create(string destinationPrefix, string upstreamPath, string? rawUpstreamPath, QueryString query,
        string? encodedQuery)
    {
        if (rawUpstreamPath is null && encodedQuery is null)
        {
            return RequestUtilities.MakeDestinationAddress(destinationPrefix, new PathString(upstreamPath), query);
        }

        // Ham olmayan parçalar (hedef URL'si, varsa çözülmüş yol ve sorgu) olağan adresten alınır: baytları iki kipte aynı
        // kalır. Olağan adres boş yola "/" yazar; normalleştirmeyen kip yazmaz.
        var normalized = RequestUtilities.MakeDestinationAddress(destinationPrefix,
            rawUpstreamPath is null ? new PathString(upstreamPath) : PathString.Empty,
            encodedQuery is null ? query : QueryString.Empty);
        var address = normalized.GetLeftPart(UriPartial.Path);
        if (!string.IsNullOrEmpty(rawUpstreamPath))
        {
            address = string.Concat(address.AsSpan(0, address.EndsWith('/') ? address.Length - 1 : address.Length),
                rawUpstreamPath);
        }

        return new Uri(address + (encodedQuery ?? normalized.Query), NonNormalized);
    }
}
