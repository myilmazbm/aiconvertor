using System.Buffers;
using System.Globalization;

namespace AiConvertor.Core.Outbound;

/// <summary>
/// Yönlendirmenin izlenebildiği origin'lerin değişmez, değer eşitlikli kümesi (K-041 (k)). Karşılaştırma şema, IDN küçük
/// harfli host ve port iledir; yazılmamış port şemanın varsayılanıdır. Eşitlik öğelerin sırasından ve yazımından
/// bağımsızdır: küme istemci önbelleğinin anahtarına girer (K-018).
/// </summary>
public sealed class OutboundOriginSet : IEquatable<OutboundOriginSet>
{
    private const string HttpPrefix = "http://";
    private const string HttpsPrefix = "https://";

    // Yol, sorgu, fragment ve userinfo ayraçları ile boşluk. Ham metinde aranırlar: Uri "https://h/x/..", "https://h\" ve
    // "https://h " yazımlarını sessizce "https://h/" yapar; düzeltilmiş URL'ye bakmak onları geçirirdi.
    private static readonly SearchValues<char> NonAuthorityChars = SearchValues.Create("/\\?#@ \t\r\n");

    // Sıralı ve yinelenmesiz; eşitlik ve karma bu yüzden sıradan bağımsızdır ve bellek ayırmaz.
    private readonly Origin[] _origins;
    private readonly int _hashCode;

    private OutboundOriginSet(Origin[] origins)
    {
        _origins = origins;
        var hash = new HashCode();
        foreach (var origin in origins)
        {
            hash.Add(origin);
        }

        _hashCode = hash.ToHashCode();
    }

    /// <summary>Farklı origin sayısı; aynı origin'in başka yazımı ikinci kez sayılmaz.</summary>
    public int Count => _origins.Length;

    /// <summary>Origin'lerden kümeyi kurar. Öğenin biçimi <c>http(s)://host[:port]</c>'tur; sonda tek <c>/</c> olabilir.</summary>
    /// <exception cref="ArgumentNullException"><paramref name="origins"/> null.</exception>
    /// <exception cref="ArgumentException">Liste boş ya da bir öğe geçersiz; ileti öğenin değerini taşımaz.</exception>
    public static OutboundOriginSet Create(IReadOnlyList<string> origins)
    {
        ArgumentNullException.ThrowIfNull(origins);
        if (origins.Count == 0)
        {
            throw new ArgumentException("The origin list must not be empty.", nameof(origins));
        }

        var unique = new HashSet<Origin>();
        foreach (var text in origins)
        {
            if (!TryParse(text, out var origin))
            {
                throw new ArgumentException("Every origin must be http(s)://host[:port].", nameof(origins));
            }

            unique.Add(origin);
        }

        Origin[] sorted = [.. unique];
        Array.Sort(sorted);
        return new OutboundOriginSet(sorted);
    }

    /// <summary>
    /// <paramref name="uri"/>'nin origin'i kümede mi. Yalnız şema, host ve port karşılaştırılır; göreli URI ve host'u
    /// IDN'e çevrilemeyen URI hiçbir origin'e uymaz.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="uri"/> null.</exception>
    public bool Contains(Uri uri)
    {
        ArgumentNullException.ThrowIfNull(uri);
        return Origin.TryGet(uri, out var origin) && Array.IndexOf(_origins, origin) >= 0;
    }

    /// <inheritdoc/>
    public bool Equals(OutboundOriginSet? other) =>
        ReferenceEquals(this, other)
        || (other is not null && _hashCode == other._hashCode && _origins.AsSpan().SequenceEqual(other._origins));

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as OutboundOriginSet);

    /// <inheritdoc/>
    public override int GetHashCode() => _hashCode;

    /// <summary>Yalnız öğe sayısı: origin secret bir değişkenden gelebilir; host, port ve şema yazılmaz.</summary>
    public override string ToString() => Count.ToString(CultureInfo.InvariantCulture);

    /// <summary>
    /// Öğenin biçimini denetler ve normalleştirir. Snapshot doğrulayıcısı yinelenmeyi aynı normalleştirmeyle arar.
    /// </summary>
    internal static bool TryParse(string? text, out Origin origin)
    {
        origin = default;
        if (text is null)
        {
            return false;
        }

        var prefix = text.StartsWith(HttpsPrefix, StringComparison.OrdinalIgnoreCase) ? HttpsPrefix
            : text.StartsWith(HttpPrefix, StringComparison.OrdinalIgnoreCase) ? HttpPrefix
            : null;
        if (prefix is null)
        {
            return false;
        }

        var authority = text.AsSpan(prefix.Length);
        if (authority.EndsWith("/", StringComparison.Ordinal))
        {
            authority = authority[..^1];
        }

        // Sondaki ':' portu yazılmamış bir port ayracıdır; Uri onu varsayılan port sayardı.
        return !authority.IsEmpty
            && authority[^1] != ':'
            && !authority.ContainsAny(NonAuthorityChars)
            && Uri.TryCreate(text, UriKind.Absolute, out var uri)
            && Origin.TryGet(uri, out origin);
    }

    /// <summary>Normalleştirilmiş origin.</summary>
    internal readonly record struct Origin(string Scheme, string Host, int Port) : IComparable<Origin>
    {
        public bool IsHttps => string.Equals(Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal);

        // Uri şemayı küçük harfe çevirir ve yazılmamış portu varsayılanla doldurur. Host DNS adı ya da IP adresi değilse
        // (ör. 63 karakteri aşan etiket) IDN biçimi yoktur.
        public static bool TryGet(Uri uri, out Origin origin)
        {
            origin = default;
            if (!uri.IsAbsoluteUri
                || uri.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6))
            {
                return false;
            }

            try
            {
                origin = new Origin(uri.Scheme, uri.IdnHost.ToLowerInvariant(), uri.Port);
                return true;
            }
            catch (UriFormatException)
            {
                // Uri'nin kabul ettiği bazı host'lar (ör. atanmamış kod noktası) IDN'e ancak burada, istisnayla çevrilemez.
                // Değer backend'in Location başlığından da gelir; istisna isteği düşürmemelidir.
                return false;
            }
        }

        public int CompareTo(Origin other)
        {
            var result = string.CompareOrdinal(Scheme, other.Scheme);
            if (result == 0)
            {
                result = string.CompareOrdinal(Host, other.Host);
            }

            return result != 0 ? result : Port.CompareTo(other.Port);
        }

        // Kaydın üretilen metni host'u yazardı.
        public override string ToString() => nameof(Origin);
    }
}
