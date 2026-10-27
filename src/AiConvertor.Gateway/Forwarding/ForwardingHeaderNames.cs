using AiConvertor.Core.Http;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// Backend isteğinden silinen istemci kaynaklı başlıklar (FR-4.7, G-12, 2G-3): <c>X-Forwarded-</c> önekli adlar ve
/// <see cref="GatewayRemovedHeaders.Names"/>. Gerekçe listenin kendisindedir. Ad listesi Core'dadır; header-transform'un
/// yasak listesi de onu kullandığı için iki modül ayrışmaz.
/// </summary>
internal static class ForwardingHeaderNames
{
    private const string ForwardedPrefix = "X-Forwarded-";

    // İstek yolunda arayüz üzerinden gezinme numaralandırıcı ayırırdı; liste tür ilklendirmesinde diziye kopyalanır.
    private static readonly string[] RemovedNames = [.. GatewayRemovedHeaders.Names];

    /// <summary>
    /// Ad silinecekse true döner; karşılaştırma büyük/küçük harf duyarsız ve ordinaldir, dize ayrılmaz. Adında
    /// <c>_</c> bulunan başlıkta <c>_</c> ile <c>-</c> eşdeğer sayılır ve <c>X-Correlation-ID</c> de silinir: CGI, WSGI
    /// ve PHP bu adları <c>HTTP_X_FORWARDED_FOR</c> biçimine eşler ve gateway'in yazdığı değeri ezebilir.
    /// </summary>
    public static bool ShouldRemove(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        var underscore = name.Contains('_', StringComparison.Ordinal);
        if (name.Length >= ForwardedPrefix.Length && Matches(name.AsSpan(0, ForwardedPrefix.Length), ForwardedPrefix,
                underscore))
        {
            return true;
        }

        foreach (var candidate in RemovedNames)
        {
            if (Matches(name, candidate, underscore))
            {
                return true;
            }
        }

        return underscore && Matches(name, CorrelationId.HeaderName, underscore);
    }

    // '_' dışındaki parçalar OrdinalIgnoreCase ile karşılaştırılır; '_' yalnız adaydaki '-'ye denk gelir.
    private static bool Matches(ReadOnlySpan<char> name, string candidate, bool underscore)
    {
        if (!underscore)
        {
            return name.Equals(candidate, StringComparison.OrdinalIgnoreCase);
        }

        if (name.Length != candidate.Length)
        {
            return false;
        }

        var start = 0;
        while (true)
        {
            var next = name[start..].IndexOf('_');
            var end = next < 0 ? name.Length : start + next;
            if (!name[start..end].Equals(candidate.AsSpan(start, end - start), StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (next < 0)
            {
                return true;
            }

            if (candidate[end] != '-')
            {
                return false;
            }

            start = end + 1;
        }
    }
}
