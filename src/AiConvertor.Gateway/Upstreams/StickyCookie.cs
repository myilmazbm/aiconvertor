using System.Buffers;
using System.Buffers.Binary;
using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;

namespace AiConvertor.Gateway.Upstreams;

/// <summary>
/// Bir proxy'nin imzalı sticky çerezi (FR-2.3, K-042 (c)–(f)): adı, değeri, doğrulaması, <c>Set-Cookie</c> satırı ve
/// <c>Cookie</c> başlığından çıkarılması. Derlemede proxy başına bir kez kurulur; değişmezdir ve eşzamanlı kullanıma
/// açıktır.
/// <para>
/// Değer, base64url(sürüm 1 bayt ‖ bitiş 8 bayt ‖ hedef kimliği 16 bayt ‖ HMAC-SHA256 32 bayt) metnidir. Bitiş, büyük
/// uçlu Unix saniyesidir. Hedef kimliği hedefin URL'sini açığa çıkarmaz. Aynı ayarla kurulan bütün gateway'ler aynı
/// değeri üretir ve birbirinin çerezini okur.
/// </para>
/// </summary>
internal sealed class StickyCookie
{
    private const byte Version = 1;
    private const int ExpirySize = sizeof(long);
    private const int TargetIdSize = 16;
    private const int TargetIdOffset = 1 + ExpirySize;
    private const int SignatureOffset = TargetIdOffset + TargetIdSize;
    private const int PayloadSize = SignatureOffset + HMACSHA256.HashSizeInBytes;

    // 57 bayt 76 karaktere artık bitsiz bölünür: bir değerin tek bir yazımı vardır.
    private const int ValueLength = PayloadSize / 3 * 4;

    private const int LengthPrefixSize = sizeof(int);

    // Doğrulanmış adlarla (en çok 64 karakter) imza girdisi en çok 183 bayttır ve yığın tamponuna sığar.
    private const int MaxStackBytes = 256;
    private const int MaxStackChars = 512;

    private const string DefaultNamePrefix = "aic-sticky-";
    private const string Whitespace = " \t";

    private static readonly long MaxExpiry = DateTimeOffset.MaxValue.ToUnixTimeSeconds();

    private readonly byte[] _key;
    private readonly byte[] _signaturePrefix;
    private readonly byte[][] _targetIds;
    private readonly int _ttlSeconds;

    private StickyCookie(string name, int ttlSeconds, byte[] key, byte[] signaturePrefix, byte[][] targetIds)
    {
        Name = name;
        _ttlSeconds = ttlSeconds;
        _key = key;
        _signaturePrefix = signaturePrefix;
        _targetIds = targetIds;
    }

    /// <summary>Çerezin adı: yazılmış ad ya da proxy kimliğinden türeyen varsayılan ad.</summary>
    public string Name { get; }

    /// <summary>Yazılan çerezin ömrü; <c>Max-Age</c> değeridir.</summary>
    public TimeSpan Ttl => TimeSpan.FromSeconds(_ttlSeconds);

    /// <summary>
    /// Çerezi kurar ve hedef kimliklerini hesaplar. Değerler doğrulanmış snapshot'tan gelir; anahtarın uzunluğunu
    /// <c>StickySigningKeyCheck</c> denetler.
    /// </summary>
    /// <param name="environmentName">Ortam adı; başka ortamın çerezi geçersizdir.</param>
    /// <param name="proxyId">Proxy kimliği; başka proxy'nin çerezi geçersizdir.</param>
    /// <param name="cookieName">Yazılmış ad; null ise ad proxy kimliğinden türer ve iki proxy birbirini ezmez.</param>
    /// <param name="ttlSeconds">Çerezin ömrü.</param>
    /// <param name="signingKey">Çözülmüş imza anahtarı; hiçbir çıktıya yazılmaz.</param>
    /// <param name="targetUrls">Primary hedefler; indeksler bu listenin sırasıdır. Sondaki '/' kırpılır.</param>
    public static StickyCookie Create(string environmentName, string proxyId, string? cookieName, int ttlSeconds,
        string signingKey, IReadOnlyList<string> targetUrls)
    {
        ArgumentNullException.ThrowIfNull(environmentName);
        ArgumentNullException.ThrowIfNull(proxyId);
        ArgumentNullException.ThrowIfNull(signingKey);
        ArgumentNullException.ThrowIfNull(targetUrls);

        var key = Encoding.UTF8.GetBytes(signingKey);
        var environment = Encoding.UTF8.GetBytes(environmentName);
        var proxy = Encoding.UTF8.GetBytes(proxyId);

        var targetIds = new byte[targetUrls.Count][];
        for (var i = 0; i < targetIds.Length; i++)
        {
            var url = Encoding.UTF8.GetBytes(targetUrls[i].TrimEnd('/'));
            targetIds[i] = HMACSHA256.HashData(key, JoinFields("target"u8, environment, proxy, url))[..TargetIdSize];
        }

        // İmza girdisinin istekler arasında değişmeyen başı; bitiş ve hedef kimliği Sign'da eklenir.
        var signaturePrefix = JoinFields("cookie"u8, [Version], environment, proxy);
        return new StickyCookie(cookieName ?? DefaultName(proxy), ttlSeconds, key, signaturePrefix, targetIds);
    }

    /// <summary>
    /// İstekteki geçerli çerezin hedefini verir. Eksik, yinelenen, bozuk, süresi dolmuş, başka bağlam için imzalanmış ya
    /// da listede olmayan hedefi gösteren çerez false'tur (K-042 (f)). İstek yolundadır: ayırma yapmaz ve istisna
    /// fırlatmaz.
    /// </summary>
    /// <param name="cookieHeader">Ham <c>Cookie</c> satırları. <c>Request.Cookies</c> yinelenen adı gizler ve
    /// kullanılmaz.</param>
    /// <param name="now">Denetim anı.</param>
    /// <param name="index">Hedefin <see cref="Create"/> listesindeki indeksi; false dönüşte -1.</param>
    /// <param name="expiresAt">Çerezin bitişi; bu anda çerez dolmuştur. false dönüşte varsayılan değerdir.</param>
    public bool TryRead(StringValues cookieHeader, DateTimeOffset now, out int index, out DateTimeOffset expiresAt)
    {
        index = -1;
        expiresAt = default;

        // Yinelenen adda hangi değerin geçerli olduğu bilinemez.
        if (Count(cookieHeader, out var value) != 1 || value.Length != ValueLength)
        {
            return false;
        }

        Span<byte> payload = stackalloc byte[PayloadSize];
        if (Base64Url.DecodeFromChars(value, payload, out _, out var written) != OperationStatus.Done
            || written != PayloadSize
            || payload[0] != Version)
        {
            return false;
        }

        // İmza geçmeden bitiş ve hedef kimliği yorumlanmaz.
        Span<byte> signature = stackalloc byte[HMACSHA256.HashSizeInBytes];
        Sign(payload[1..TargetIdOffset], payload[TargetIdOffset..SignatureOffset], signature);
        if (!CryptographicOperations.FixedTimeEquals(signature, payload[SignatureOffset..]))
        {
            return false;
        }

        // Üst sınır, anahtarı bilen başka bir üreticinin değerinde FromUnixTimeSeconds'ın fırlatmasını önler.
        var expiry = BinaryPrimitives.ReadInt64BigEndian(payload[1..]);
        if (expiry <= now.ToUnixTimeSeconds() || expiry > MaxExpiry)
        {
            return false;
        }

        // En çok 64 hedef vardır. Kimlik imzayla doğrulandı; sabit zamanlı karşılaştırma gerekmez.
        for (var i = 0; i < _targetIds.Length; i++)
        {
            if (payload[TargetIdOffset..SignatureOffset].SequenceEqual(_targetIds[i]))
            {
                index = i;
                expiresAt = DateTimeOffset.FromUnixTimeSeconds(expiry);
                return true;
            }
        }

        return false;
    }

    /// <summary>Hedefi gösteren çerezin <c>Set-Cookie</c> satırı. Bitiş, <paramref name="now"/> ve
    /// <see cref="Ttl"/> toplamıdır (saniyeye kırpılır).</summary>
    /// <param name="index">Hedefin <see cref="Create"/> listesindeki indeksi.</param>
    /// <param name="encodedPath"><see cref="EncodePath"/>'in sonucu; burada yeniden kodlanmaz.</param>
    /// <param name="secure">İstemci HTTPS kullanıyor mu.</param>
    /// <param name="now">Yazım anı.</param>
    public string CreateSetCookie(int index, string encodedPath, bool secure, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(encodedPath);

        Span<byte> payload = stackalloc byte[PayloadSize];
        payload[0] = Version;
        BinaryPrimitives.WriteInt64BigEndian(payload[1..], now.ToUnixTimeSeconds() + _ttlSeconds);
        _targetIds[index].CopyTo(payload[TargetIdOffset..]);
        Sign(payload[1..TargetIdOffset], payload[TargetIdOffset..SignatureOffset], payload[SignatureOffset..]);

        Span<char> value = stackalloc char[ValueLength];
        Base64Url.EncodeToChars(payload, value);
        return string.Create(CultureInfo.InvariantCulture,
            $"{Name}={value}; Max-Age={_ttlSeconds}; Path={encodedPath}; HttpOnly; SameSite=Lax{(secure ? "; Secure" : "")}");
    }

    /// <summary>
    /// Sticky adını taşıyan bütün çerezleri atar; geçersiz ve yinelenen olanlar da gider. Öteki çerezlerin baytları ve
    /// sırası değişmez; çerez atılan satırın sonundaki boşluk ve HTAB da atılır. Ad yoksa aynı değer kırpılmadan döner ve
    /// ayırma yoktur; başka çerez yoksa sonuç boştur.
    /// </summary>
    public StringValues Remove(StringValues cookieHeader)
    {
        if (Count(cookieHeader, out _) == 0)
        {
            return cookieHeader;
        }

        var remaining = StringValues.Empty;
        foreach (var line in cookieHeader)
        {
            remaining = StringValues.Concat(remaining, RemoveFromLine(line));
        }

        return remaining;
    }

    /// <summary>
    /// Taban yolunun <c>Path</c> özniteliğindeki yazımı: URL kodludur, <c>;</c> öznitelik ayırıcısı olduğu için
    /// <c>%3B</c> olur.
    /// </summary>
    public static string EncodePath(string basePath)
    {
        ArgumentNullException.ThrowIfNull(basePath);

        // Taban yolu çözülmüş metindir. PathString geçerli görünen %HH dizisini kodlamaz; '%' bu yüzden önce kodlanır.
        return new PathString(basePath.Replace("%", "%25", StringComparison.Ordinal)).ToUriComponent()
            .Replace(";", "%3B", StringComparison.Ordinal);
    }

    /// <summary>Yalnız tip adı; anahtar yazılmaz.</summary>
    public override string ToString() => nameof(StickyCookie);

    private static string DefaultName(ReadOnlySpan<byte> proxyId) =>
        DefaultNamePrefix + Convert.ToHexStringLower(SHA256.HashData(proxyId).AsSpan(0, 4));

    // Uzunluk önekleri alan sınırlarını tek anlamlı yapar: ("a", "bc") ile ("ab", "c") farklı girdidir.
    private static byte[] JoinFields(ReadOnlySpan<byte> label, params ReadOnlySpan<byte[]> fields)
    {
        var length = LengthPrefixSize + label.Length;
        foreach (var field in fields)
        {
            length += LengthPrefixSize + field.Length;
        }

        var joined = new byte[length];
        var written = WriteField(joined, label);
        foreach (var field in fields)
        {
            written += WriteField(joined.AsSpan(written), field);
        }

        return joined;
    }

    private static int WriteField(Span<byte> destination, ReadOnlySpan<byte> field)
    {
        BinaryPrimitives.WriteInt32BigEndian(destination, field.Length);
        field.CopyTo(destination[LengthPrefixSize..]);
        return LengthPrefixSize + field.Length;
    }

    private void Sign(ReadOnlySpan<byte> expiry, ReadOnlySpan<byte> targetId, Span<byte> signature)
    {
        var length = _signaturePrefix.Length + (2 * LengthPrefixSize) + ExpirySize + TargetIdSize;
        var input = length <= MaxStackBytes ? stackalloc byte[MaxStackBytes] : new byte[length];
        _signaturePrefix.CopyTo(input);
        var written = _signaturePrefix.Length;
        written += WriteField(input[written..], expiry);
        written += WriteField(input[written..], targetId);
        HMACSHA256.HashData(_key, input[..written], signature);
    }

    // Sticky adının bütün satırlardaki geçiş sayısı ve son geçişin değeri.
    private int Count(StringValues cookieHeader, out ReadOnlySpan<char> value)
    {
        value = default;
        var count = 0;
        foreach (var line in cookieHeader)
        {
            foreach (var range in line.AsSpan().Split(';'))
            {
                if (IsSticky(line.AsSpan()[range], out var candidate))
                {
                    value = candidate;
                    count++;
                }
            }
        }

        return count;
    }

    // Adı taşımayan satır aynen döner; geriye çerez kalmadıysa null. Kalan parçalar olduğu gibi kopyalanır; yalnız
    // sonucun iki ucundaki boşluk ve HTAB atılır. Baştaki, atılan çerezin ayırıcısına aittir. Sondaki kalırsa değer
    // geçersizdir (RFC 9113 §8.2.1): katı HTTP/2 hedef akışı sıfırlar ve suçlanır.
    private string? RemoveFromLine(string? line)
    {
        if (line is null || Count(line, out _) == 0)
        {
            return line;
        }

        var buffer = line.Length <= MaxStackChars ? stackalloc char[MaxStackChars] : new char[line.Length];
        var written = 0;
        foreach (var range in line.AsSpan().Split(';'))
        {
            var part = line.AsSpan()[range];
            if (IsSticky(part, out _))
            {
                continue;
            }

            if (written == 0)
            {
                part = part.TrimStart(Whitespace);
            }
            else
            {
                buffer[written++] = ';';
            }

            part.CopyTo(buffer[written..]);
            written += part.Length;
        }

        return written == 0 ? null : new string(((ReadOnlySpan<char>)buffer[..written]).TrimEnd(Whitespace));
    }

    // Parçalar RFC 6265'e göre yalnız ';' ile ayrılır; tırnak ';' karakterini korumaz. Ad ordinal karşılaştırılır.
    private bool IsSticky(ReadOnlySpan<char> part, out ReadOnlySpan<char> value)
    {
        part = part.Trim(Whitespace);
        if (part.Length > Name.Length && part[Name.Length] == '=' && part.StartsWith(Name, StringComparison.Ordinal))
        {
            value = part[(Name.Length + 1)..];
            return true;
        }

        value = default;
        return false;
    }
}
