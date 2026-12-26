using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace AiConvertor.Gateway.Upstreams;

/// <summary>
/// <c>ip_hash</c>'in hedef seçimi: rendezvous karması (FR-2.3, K-042 (b)). Bütün gateway örnekleri aynı adres için aynı
/// hedefi seçer; bu yüzden baytların düzeni ve karıştırma sabittir ve sabit vektör testiyle kilitlidir. Süreç başına
/// değişen <see cref="HashCode"/> kullanılmaz. Özet yalnız derlemede (<see cref="Seed"/>) hesaplanır; öteki üyeler istek
/// yolundadır ve ayırma yapmaz.
/// </summary>
internal static class RendezvousHash
{
    private const int Ipv6Length = 16;
    private const int Ipv4Length = 4;

    /// <summary>
    /// Hedefin tohumu: SHA-256(ortam adı, proxy kimliği, kırpılmış hedef URL'si) değerinin ilk 8 baytı, büyük uçlu. Her
    /// alan UTF-8'dir ve önünde 4 baytlık büyük uçlu bayt uzunluğu vardır; alan sınırı kayan iki girdi böylece aynı özeti
    /// vermez.
    /// </summary>
    public static ulong Seed(string environmentName, string proxyId, string url)
    {
        ArgumentNullException.ThrowIfNull(environmentName);
        ArgumentNullException.ThrowIfNull(proxyId);
        ArgumentNullException.ThrowIfNull(url);

        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        AppendField(hash, environmentName);
        AppendField(hash, proxyId);
        AppendField(hash, url);
        Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
        hash.GetHashAndReset(digest);
        return BinaryPrimitives.ReadUInt64BigEndian(digest);
    }

    /// <summary>
    /// Adresin 8 baytlık anahtarı: IPv4'te üst 4 bayt sıfırdır, IPv6'da ilk 64 bittir (/64; istemci kendi ağında adres
    /// değiştirse de aynı hedefte kalır). IPv4-eşlenmiş adres IPv4'ün anahtarını verir. Adres yoksa ya da bilinmiyorsa
    /// (<see cref="IPAddress.IPv6None"/>, FR-4.7) false döner: tercih yoktur.
    /// </summary>
    public static bool TryGetAddressKey(IPAddress? address, out ulong key)
    {
        key = 0;
        if (address is null || address.Equals(IPAddress.IPv6None))
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[Ipv6Length];
        if (!address.TryWriteBytes(bytes, out var written))
        {
            return false;
        }

        // Eşlenmiş adresin IPv4'ü son 4 bayttadır; MapToIPv4 istek başına nesne ayırırdı.
        key = written == Ipv4Length ? BinaryPrimitives.ReadUInt32BigEndian(bytes)
            : address.IsIPv4MappedToIPv6 ? BinaryPrimitives.ReadUInt32BigEndian(bytes[^Ipv4Length..])
            : BinaryPrimitives.ReadUInt64BigEndian(bytes);
        return true;
    }

    /// <summary>Standart SplitMix64 adımı; toplama ve çarpma 2^64'te taşar.</summary>
    public static ulong Mix(ulong value)
    {
        unchecked
        {
            var z = value + 0x9E3779B97F4A7C15;
            z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9;
            z = (z ^ (z >> 27)) * 0x94D049BB133111EB;
            return z ^ (z >> 31);
        }
    }

    /// <summary>
    /// Puanı (<c>Mix(tohum XOR anahtar)</c>) en büyük olan tohumun indeksi; eşitlikte küçük indeks. Tohum yoksa -1.
    /// Hedef eklenince ya da silinince yalnız o hedefin istemcileri yer değiştirir: ötekilerin puanları değişmez.
    /// </summary>
    public static int Select(ReadOnlySpan<ulong> seeds, ulong key)
    {
        var selected = -1;
        var highest = 0UL;
        for (var i = 0; i < seeds.Length; i++)
        {
            var score = Mix(seeds[i] ^ key);
            if (selected < 0 || score > highest)
            {
                selected = i;
                highest = score;
            }
        }

        return selected;
    }

    private static void AppendField(IncrementalHash hash, string value)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        Span<byte> length = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(length, bytes.Length);
        hash.AppendData(length);
        hash.AppendData(bytes);
    }
}
