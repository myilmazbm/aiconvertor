using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Primitives;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// FR-4.7 sonucu. <see cref="ClientIp"/> tüm IP tabanlı politikaların ve loglamanın kullandığı gerçek istemci
/// adresidir; istemci bilinmiyorsa <see cref="IPAddress.IPv6None"/>'dır. <see cref="ForwardedFor"/> backend'e tek
/// değerle iletilecek X-Forwarded-For zinciridir. <see cref="PeerTrusted"/>, TCP peer'in güvenilir proxy listesinde
/// olduğunu gösterir. <see cref="ClientHops"/>, istemci öğesinin gelen zincirde sağdan kaçıncı öğe olduğudur (en
/// sağdaki 1; bilinmeyen istemcide okunamayan öğenin konumu); ClientIp peer'in kendisiyse 0'dır. X-Forwarded-Proto bu
/// konuma hizalı okunur.
/// </summary>
internal readonly record struct ClientAddress(IPAddress ClientIp, string ForwardedFor, bool PeerTrusted, int ClientHops);

/// <summary>
/// <c>forwarded</c> modunda istemci öğesinden seçilen değerler: <see cref="Proto"/> yalnız <c>http</c>/<c>https</c>,
/// <see cref="Host"/> yalnız izinli host listesindeyse doludur.
/// </summary>
internal readonly record struct ForwardedSelection(string? Proto, string? Host);

/// <summary>
/// Gerçek istemci IP'sini X-Forwarded-For ya da Forwarded zincirinden çözer (FR-4.7). Zincir yalnız güvenilir bir
/// peer'den gelirse okunur ve sağdan sola yürünür: ilk güvenilmeyen hop istemcidir. Sahte öğeler, gerçek istemcinin
/// solunda kaldığı için hiç okunmaz. Güvenilir hop'lardan sonra okunamayan öğede istemci bilinmez (fail-closed).
/// </summary>
internal static class ClientAddressResolver
{
    private const int MaxForwardedElements = 32;

    // IPv6 metni en çok 45 karakterdir; peer'in scope id'si ("%4294967295") de sığsın diye pay bırakılır.
    private const int MaxAddressLength = 64;

    private const string Separator = ", ";

    private static readonly int BufferLength = (MaxForwardedElements + 1) * (MaxAddressLength + Separator.Length);

    // Boşluk, '%' (scope id) ve onaltılık IPv4 yazımındaki 'x' gibi karakterler baştan elenir.
    private static readonly SearchValues<char> ElementChars = SearchValues.Create("0123456789abcdefABCDEF.:[]");

    private static readonly SearchValues<char> Ipv4Chars = SearchValues.Create("0123456789.");

    // RFC 7239 obfport: "_" 1*(ALPHA / DIGIT / "." / "_" / "-").
    private static readonly SearchValues<char> ObfuscatedChars =
        SearchValues.Create("-._0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");

    public static ClientAddress Resolve(IPAddress? peer, StringValues xForwardedFor,
        IReadOnlyList<IPNetwork> trustedProxies)
    {
        ArgumentNullException.ThrowIfNull(trustedProxies);
        if (peer is null)
        {
            // Peer'i bilinmeyen bağlantı hiçbir proxy'ye eşleşemez; başlıklara güvenmek için dayanak yoktur.
            return Untrusted(IPAddress.IPv6None);
        }

        peer = Normalize(peer);
        if (!IsTrusted(peer, trustedProxies))
        {
            return Untrusted(peer);
        }

        // Zincir sağdan sola yürünürken ForwardedFor da tamponun sonundan başa doğru yazılır; öğeler için ara liste
        // ya da öğe başına dize ayrılmaz.
        var buffer = ArrayPool<char>.Shared.Rent(BufferLength);
        try
        {
            var position = Prepend(buffer, buffer.Length, peer, separator: false);
            var (clientIp, hops) = Walk(xForwardedFor, peer, trustedProxies, buffer, ref position);
            return new ClientAddress(clientIp, new string(buffer, position, buffer.Length - position), true, hops);
        }
        finally
        {
            ArrayPool<char>.Shared.Return(buffer);
        }
    }

    /// <summary>
    /// <c>Forwarded</c> başlığıyla çözer. Güvenilir peer'de öğeler sağdan yürünür; okuyucunun 32 öğe sınırında durulur
    /// ve istemci en soldaki okunan adrestir. Adres olmayan <c>for</c> (ör. <c>unknown</c>, gizlenmiş düğüm) ya da
    /// bozuk öğe istemci öğesidir ve istemci bilinmez: <see cref="IPAddress.IPv6None"/>, ForwardedFor'da <c>::</c>.
    /// <paramref name="selection"/> istemci öğesinin proto ve host değerleridir; öğe yürünmediyse ya da bozuksa
    /// default.
    /// </summary>
    public static ClientAddress ResolveForwarded(IPAddress? peer, StringValues forwarded, ForwardingSettings settings,
        out ForwardedSelection selection)
    {
        ArgumentNullException.ThrowIfNull(settings);
        selection = default;
        if (peer is null)
        {
            return Untrusted(IPAddress.IPv6None);
        }

        peer = Normalize(peer);
        if (!IsTrusted(peer, settings.TrustedProxies))
        {
            return Untrusted(peer);
        }

        var buffer = ArrayPool<char>.Shared.Rent(BufferLength);
        try
        {
            var position = Prepend(buffer, buffer.Length, peer, separator: false);
            var clientIp = peer;
            var hops = 0;
            ReadOnlySpan<char> proto = default;
            ReadOnlySpan<char> host = default;
            var reader = new ForwardedHeaderReader(forwarded);
            while (true)
            {
                var status = reader.ReadPrevious(out var element);
                if (status == ForwardedReadStatus.End)
                {
                    break;
                }

                hops++;
                if (status == ForwardedReadStatus.Malformed)
                {
                    // Güvenilir hop'lardan sonra okunamayan öğe istemci öğesidir. Sağındaki güvenilir adrese düşmek
                    // izin listesini proxy'nin ağına açardı; istemci bilinmez ve proto/host isteğin kendi değerleridir.
                    clientIp = IPAddress.IPv6None;
                    position = Prepend(buffer, position, clientIp, separator: true);
                    proto = default;
                    host = default;
                    break;
                }

                proto = element.Proto;
                host = element.Host;

                // Bilinmeyen hop'ta durulur: "::" güvenilir listeye girse bile solundaki öğeler istemcinin yazabildiği
                // değerlerdir ve bilinmeyen istemci hiçbir izin listesine girmez (fail-closed).
                var known = TryParseForwardedFor(element.For, out var address);
                clientIp = address ?? IPAddress.IPv6None;
                position = Prepend(buffer, position, clientIp, separator: true);
                if (!known || !IsTrusted(clientIp, settings.TrustedProxies))
                {
                    break;
                }
            }

            if (hops > 0)
            {
                selection = new ForwardedSelection(ParseProto(proto),
                    !host.IsEmpty && settings.IsTrustedHost(host) ? host.ToString() : null);
            }

            return new ClientAddress(clientIp, new string(buffer, position, buffer.Length - position), true, hops);
        }
        finally
        {
            ArrayPool<char>.Shared.Return(buffer);
        }
    }

    /// <summary>Büyük/küçük harf duyarsız <c>http</c> ya da <c>https</c> ise küçük harfli sabiti, değilse null döner.</summary>
    public static string? ParseProto(ReadOnlySpan<char> value) =>
        value.Equals("https", StringComparison.OrdinalIgnoreCase) ? "https"
        : value.Equals("http", StringComparison.OrdinalIgnoreCase) ? "http"
        : null;

    /// <summary>
    /// Forwarded <c>for</c> değerinden adres: <c>a.b.c.d</c> ya da <c>[v6]</c>, ikisi de isteğe bağlı <c>:port</c>
    /// ile. Port 1–5 rakam ya da <c>_</c> ile başlayan gizlenmiş porttur ve atılır. Köşeli parantezsiz IPv6 adres
    /// sayılmaz.
    /// </summary>
    private static bool TryParseForwardedFor(ReadOnlySpan<char> value, [NotNullWhen(true)] out IPAddress? address)
    {
        address = null;
        return TrySplitNode(value, out var node, out var suffix)
            && IsPortSuffix(suffix, obfuscated: true)
            && TryParseElement(node, out address);
    }

    /// <summary>
    /// Tek bir XFF öğesini ayrıştırır: çıplak IPv4, çıplak IPv6, <c>[IPv6]</c>, <c>a.b.c.d:port</c> ya da
    /// <c>[IPv6]:port</c>. Port 1–5 ondalık rakamdır ve atılır; gizlenmiş port (<c>_</c>) yalnız Forwarded içindir.
    /// </summary>
    private static bool TryParseForwardedForElement(ReadOnlySpan<char> value,
        [NotNullWhen(true)] out IPAddress? address)
    {
        // Köşeli parantezsiz IPv6 XFF'de geçerlidir; düğüm/port ayrılamayan değer çıplak adres olarak denenir.
        if (!TrySplitNode(value, out var node, out var suffix))
        {
            return TryParseElement(value, out address);
        }

        address = null;
        return IsPortSuffix(suffix, obfuscated: false) && TryParseElement(node, out address);
    }

    /// <summary>
    /// Değeri düğüm ve port ekine ayırır: <c>[</c> ile başlıyorsa düğüm kapanan paranteze, değilse ilk <c>:</c>'ye
    /// kadardır. Düğüm köşeli parantezli ya da dört ondalık oktetli IPv4 biçiminde değilse false döner.
    /// </summary>
    private static bool TrySplitNode(ReadOnlySpan<char> value, out ReadOnlySpan<char> node,
        out ReadOnlySpan<char> suffix)
    {
        var end = value.StartsWith('[') ? value.IndexOf(']') + 1 : value.IndexOf(':');
        if (end <= 0)
        {
            end = value.Length;
        }

        // IPv4 yalnız dört ondalık oktettir: "1.2.3" gibi kısaltmalar ve köşeli parantezsiz IPv6 elenir.
        node = value[..end];
        suffix = value[end..];
        return !node.IsEmpty
            && (node[0] == '[' || (node.Count('.') == 3 && !node.ContainsAnyExcept(Ipv4Chars)));
    }

    private static bool IsPortSuffix(ReadOnlySpan<char> suffix, bool obfuscated)
    {
        if (suffix.IsEmpty)
        {
            return true;
        }

        var port = suffix[1..];
        return suffix[0] == ':' && (port.StartsWith('_')
            ? obfuscated && port.Length > 1 && !port[1..].ContainsAnyExcept(ObfuscatedChars)
            : port.Length is >= 1 and <= 5 && !port.ContainsAnyExceptInRange('0', '9'));
    }

    /// <summary>
    /// Tek bir adresi ayrıştırır: çıplak IPv4, çıplak IPv6 ya da <c>[IPv6]</c>. Port içeren, boş, boşluk ya da
    /// scope id içeren değerlerde false döner. IPv4-eşlenmiş adres IPv4'e indirgenir.
    /// </summary>
    private static bool TryParseElement(ReadOnlySpan<char> element, [NotNullWhen(true)] out IPAddress? address)
    {
        address = null;
        if (element.IsEmpty || element.ContainsAnyExcept(ElementChars))
        {
            return false;
        }

        var bracketed = element[0] == '[';
        if (bracketed)
        {
            if (element.Length < 2 || element[^1] != ']')
            {
                return false;
            }

            element = element[1..^1];
        }

        // IPAddress.TryParse "[::1]:80" biçimini portu atarak kabul eder; parantez yalnız dış sarmalayıcı olabilir.
        // "1.2.3.4:80" ise ':' içerdiği için IPv6 olarak ayrıştırılır ve reddedilir.
        if (element.ContainsAny('[', ']') || !IPAddress.TryParse(element, out var parsed))
        {
            return false;
        }

        if (bracketed && parsed.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return false;
        }

        address = Normalize(parsed);
        return true;
    }

    /// <summary>
    /// Zinciri sağdan sola yürür. Dönen <c>Hops</c> ForwardedFor'a eklenen öğe sayısıdır; son eklenen öğe istemci
    /// olduğu için bu sayı istemcinin sağdan konumuna eşittir. Tüm satırları boş ya da yalnız boşluk/sekme olan
    /// başlık, başlık yok sayılır.
    /// </summary>
    private static (IPAddress ClientIp, int Hops) Walk(StringValues xForwardedFor, IPAddress peer,
        IReadOnlyList<IPNetwork> trustedProxies, Span<char> buffer, ref int position)
    {
        var clientIp = peer;
        var hops = 0;
        if (IsBlank(xForwardedFor))
        {
            return (clientIp, hops);
        }

        for (var i = xForwardedFor.Count - 1; i >= 0; i--)
        {
            ReadOnlySpan<char> rest = xForwardedFor[i];
            while (true)
            {
                // Çok uzun zincir yalnız son 32 öğesiyle değerlendirilir; hepsi güvenilirse en soldaki istemci olur.
                if (hops == MaxForwardedElements)
                {
                    return (clientIp, hops);
                }

                var comma = rest.LastIndexOf(',');
                if (!TryParseForwardedForElement(rest[(comma + 1)..].Trim(" \t"), out var address))
                {
                    // Güvenilir hop'lardan sonra okunamayan öğe istemci öğesidir ve istemci bilinmez. Sağındaki
                    // güvenilir adrese düşmek, izin listesini proxy'nin ağına açardı (fail-closed).
                    position = Prepend(buffer, position, IPAddress.IPv6None, separator: true);
                    return (IPAddress.IPv6None, hops + 1);
                }

                position = Prepend(buffer, position, address, separator: true);
                clientIp = address;
                hops++;
                if (!IsTrusted(address, trustedProxies))
                {
                    return (clientIp, hops);
                }

                if (comma < 0)
                {
                    break;
                }

                rest = rest[..comma];
            }
        }

        return (clientIp, hops);
    }

    private static bool IsBlank(StringValues values)
    {
        for (var i = 0; i < values.Count; i++)
        {
            if (values[i].AsSpan().ContainsAnyExcept(' ', '\t'))
            {
                return false;
            }
        }

        return true;
    }

    private static int Prepend(Span<char> buffer, int position, IPAddress address, bool separator)
    {
        Span<char> text = stackalloc char[MaxAddressLength];
        // MaxAddressLength her adres metnine yeter; biçimlendirme bu yüzden başarısız olamaz.
        address.TryFormat(text, out var length);
        if (separator)
        {
            position -= Separator.Length;
            Separator.CopyTo(buffer[position..]);
        }

        position -= length;
        text[..length].CopyTo(buffer[position..]);
        return position;
    }

    private static bool IsTrusted(IPAddress address, IReadOnlyList<IPNetwork> trustedProxies)
    {
        for (var i = 0; i < trustedProxies.Count; i++)
        {
            if (trustedProxies[i].Contains(address))
            {
                return true;
            }
        }

        return false;
    }

    private static IPAddress Normalize(IPAddress address) =>
        address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    private static ClientAddress Untrusted(IPAddress peer) => new(peer, peer.ToString(), false, 0);
}
