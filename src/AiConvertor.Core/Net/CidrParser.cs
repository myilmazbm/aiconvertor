using System.Buffers;
using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace AiConvertor.Core.Net;

/// <summary>
/// CIDR metinlerinin tek ayrıştırıcısı. Kural listeleri, snapshot doğrulayıcısı ve Outbound Guard aynı katı
/// kuralları uygular; aynı metin her yerde aynı ağı anlatır.
/// </summary>
public static class CidrParser
{
    // Boşluk, '%' (scope id), köşeli parantez, 'x' (onaltılık IPv4) gibi karakterler baştan elenir.
    private static readonly SearchValues<char> AllowedChars = SearchValues.Create("0123456789abcdefABCDEF.:/");

    /// <summary>
    /// <paramref name="text"/> metnini ağa çevirir. '/' yoksa tek adres /32 ya da /128 sayılır; IPv4-eşlenmiş tek
    /// adres IPv4 /32'ye indirgenir. Host bitleri sıfır olmayan, önek aralığı dışında kalan, boşluk ya da scope id
    /// içeren, '/' ile IPv4-eşlenmiş biçimde yazılan ve bozuk metinlerde false döner.
    /// </summary>
    public static bool TryParse(string text, out IPNetwork network)
    {
        network = default;
        if (string.IsNullOrEmpty(text) || text.AsSpan().ContainsAnyExcept(AllowedChars))
        {
            return false;
        }

        var span = text.AsSpan();
        var slash = span.IndexOf('/');
        var addressText = slash < 0 ? span : span[..slash];
        if (!HasCanonicalIPv4Part(addressText) || !IPAddress.TryParse(addressText, out var address))
        {
            return false;
        }

        if (slash < 0)
        {
            if (address.IsIPv4MappedToIPv6)
            {
                address = address.MapToIPv4();
            }

            network = new IPNetwork(address, MaxPrefix(address));
            return true;
        }

        // '/' ile IPv4-eşlenmiş aralık IPv4 kurallarına hiç uymaz (kurallar indirgenmiş adrese uygulanır); kullanıcı
        // aralığı IPv4 olarak yazmalıdır.
        if (address.IsIPv4MappedToIPv6
            || !TryParsePrefix(span[(slash + 1)..], MaxPrefix(address), out var prefix)
            || HasHostBits(address, prefix))
        {
            return false;
        }

        network = new IPNetwork(address, prefix);
        return true;
    }

    private static int MaxPrefix(IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;

    // IPAddress.TryParse "10.1", "167772161" ve "010.0.0.1" (sekizlik) gibi biçimleri de kabul eder. Kural
    // listesinde bunlar yazanın niyetinden farklı bir ağ anlatabilir; bu yüzden IPv4 kısmı yalnız dört ondalık
    // oktetle ve baştaki sıfır olmadan yazılabilir.
    private static bool HasCanonicalIPv4Part(ReadOnlySpan<char> address)
    {
        var colon = address.LastIndexOf(':');
        var tail = address[(colon + 1)..];
        if (colon >= 0 && !tail.Contains('.'))
        {
            return true;
        }

        var octets = 0;
        foreach (var range in tail.Split('.'))
        {
            var octet = tail[range];
            if (octet.Length is 0 or > 3
                || octet.ContainsAnyExceptInRange('0', '9')
                || (octet.Length > 1 && octet[0] == '0'))
            {
                return false;
            }

            octets++;
        }

        return octets == 4;
    }

    private static bool TryParsePrefix(ReadOnlySpan<char> text, int maxPrefix, out int prefix)
    {
        // NumberStyles.None işaret, boşluk ve ayraç kabul etmez; yalnız rakamlar kalır.
        if (text.Length is > 0 and <= 3
            && int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out prefix)
            && prefix <= maxPrefix)
        {
            return true;
        }

        prefix = 0;
        return false;
    }

    private static bool HasHostBits(IPAddress address, int prefix)
    {
        Span<byte> bytes = stackalloc byte[16];
        address.TryWriteBytes(bytes, out var length);
        bytes = bytes[..length];

        var index = prefix / 8;
        var remainingBits = prefix % 8;
        if (remainingBits != 0)
        {
            if ((bytes[index] & (0xFF >> remainingBits)) != 0)
            {
                return true;
            }

            index++;
        }

        return bytes[index..].ContainsAnyExcept((byte)0);
    }
}
