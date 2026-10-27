using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;
using AiConvertor.Core.Security;

namespace AiConvertor.Identity.Credentials;

/// <summary>
/// Kimlik bilgisi id'si, secret, API anahtarı ve istemci kimliği biçimleri ile secret özeti (docs/kimlik.md "Kimlik
/// bilgisi biçimleri", K-028 (c) ve (g)). Secret'lar kriptografik rastgele üretilir; saklanan yalnız <see cref="Hash"/>
/// çıktısıdır ve karşılaştırma <see cref="Matches"/> ile sabit zamanlıdır.
/// </summary>
/// <remarks>
/// Biçim dışı girdide ayrıştırıcılar false, karşılaştırma false döner; girdi yüzünden istisna fırlatılmaz. Hata
/// mesajları girdideki değeri içermez.
/// </remarks>
public static class CredentialSecrets
{
    /// <summary>Kimlik bilgisi id'sinin uzunluğu: 16 rastgele baytın küçük harf hex yazımı (Core kuralı).</summary>
    internal const int IdLength = CredentialFormats.IdLength;

    /// <summary>Secret'ın uzunluğu: 32 rastgele baytın dolgusuz base64url yazımı.</summary>
    internal const int SecretLength = 43;

    internal const string ApiKeyPrefix = "aik_";

    /// <summary>API anahtarının uzunluğu: önek, id, ayırıcı ve secret.</summary>
    internal const int ApiKeyLength = 4 + IdLength + 1 + SecretLength;

    internal const string ClientIdPrefix = "cl-";

    /// <summary><c>client_id</c>'nin uzunluğu: önek ve id.</summary>
    internal const int ClientIdLength = 3 + IdLength;

    /// <summary>Özetin biçim sürümü öneki (K-027'deki <c>h1:</c> emsali; Core kuralı).</summary>
    internal const string HashPrefix = CredentialFormats.HashPrefix;

    /// <summary>
    /// Özetin uzunluğu: önek (3) ve SHA-256'nın 43 karakterlik dolgusuz base64url yazımı. Biçim kuralı
    /// <see cref="CredentialFormats.IsHashFormat"/>'tadır; sabit, desen eşleşmesinde kullanıldığı için buradadır.
    /// </summary>
    internal const int HashLength = 3 + CredentialFormats.DigestChars;

    private const int IdBytes = 16;
    private const int SecretBytes = 32;

    internal static readonly SearchValues<char> LowerHex = SearchValues.Create("0123456789abcdef");

    private static readonly SearchValues<char> Base64UrlChars =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");

    /// <summary>Yeni kimlik bilgisi id'si: 16 rastgele baytın 32 karakterlik küçük harf hex yazımı.</summary>
    public static string NewCredentialId()
    {
        Span<byte> bytes = stackalloc byte[IdBytes];
        RandomNumberGenerator.Fill(bytes);
        return Convert.ToHexStringLower(bytes);
    }

    /// <summary>Yeni secret: 32 rastgele baytın 43 karakterlik dolgusuz base64url yazımı.</summary>
    public static string NewSecret()
    {
        Span<byte> bytes = stackalloc byte[SecretBytes];
        RandomNumberGenerator.Fill(bytes);
        var secret = Base64Url.EncodeToString(bytes);
        CryptographicOperations.ZeroMemory(bytes);
        return secret;
    }

    /// <summary>API anahtarı metni: <c>aik_&lt;id&gt;_&lt;secret&gt;</c> (80 karakter).</summary>
    /// <exception cref="ArgumentException">Id ya da secret biçim dışı.</exception>
    public static string FormatApiKey(string id, string secret)
    {
        ThrowIfNotCredentialId(id);
        if (secret is not { Length: SecretLength } || secret.AsSpan().ContainsAnyExcept(Base64UrlChars))
        {
            throw new ArgumentException("The secret must be 43 base64url characters.", nameof(secret));
        }

        return string.Concat(ApiKeyPrefix, id, "_", secret);
    }

    /// <summary>
    /// API anahtarını sabit konumlarla ayrıştırır: önek <c>aik_</c>, 32 küçük harf hex, <c>_</c>, 43 base64url karakter.
    /// Biçim dışı her girdide false döner ve <paramref name="id"/> boştur.
    /// </summary>
    public static bool TryParseApiKey(ReadOnlySpan<char> key, out string id)
    {
        id = string.Empty;
        if (key.Length != ApiKeyLength
            || !key.StartsWith(ApiKeyPrefix, StringComparison.Ordinal)
            || key[ApiKeyPrefix.Length + IdLength] != '_')
        {
            return false;
        }

        var idPart = key.Slice(ApiKeyPrefix.Length, IdLength);
        if (!CredentialFormats.IsLowerHexId(idPart)
            || key[(ApiKeyLength - SecretLength)..].ContainsAnyExcept(Base64UrlChars))
        {
            return false;
        }

        id = idPart.ToString();
        return true;
    }

    /// <summary>İstemci kimliği: <c>cl-&lt;id&gt;</c> (35 karakter, <c>[a-z0-9-]</c>).</summary>
    /// <exception cref="ArgumentException">Id biçim dışı.</exception>
    public static string ClientId(string id)
    {
        ThrowIfNotCredentialId(id);
        return ClientIdPrefix + id;
    }

    /// <summary><see cref="ClientId"/>'nin tersi; biçim dışı her girdide false döner ve <paramref name="id"/> boştur.</summary>
    public static bool TryParseClientId(string clientId, out string id)
    {
        id = string.Empty;
        if (clientId is not { Length: ClientIdLength }
            || !clientId.StartsWith(ClientIdPrefix, StringComparison.Ordinal)
            || !CredentialFormats.IsLowerHexId(clientId.AsSpan(ClientIdPrefix.Length)))
        {
            return false;
        }

        id = clientId[ClientIdPrefix.Length..];
        return true;
    }

    /// <summary>
    /// Secret özeti: <c>s1:</c> + SHA-256(UTF-8(<paramref name="secret"/>))'in dolgusuz base64url yazımı (46 karakter).
    /// API anahtarında girdi anahtarın tam metni, Basic ve istemcide secret'tır. Yazım Core'dadır
    /// (<see cref="CredentialFormats.WriteDigest"/>): karşılaştırmayla aynı kod özeti üretir.
    /// </summary>
    public static string Hash(ReadOnlySpan<char> secret)
    {
        Span<char> text = stackalloc char[HashLength];
        HashPrefix.CopyTo(text);
        CredentialFormats.WriteDigest(secret, text[HashPrefix.Length..]);
        return new string(text);
    }

    /// <summary>
    /// <paramref name="secret"/>'ın özetini saklanan özetle sabit zamanda karşılaştırır. Önek ya da uzunluk farkında ve
    /// base64url dışı özette false döner; istisna fırlatmaz. Kural Core'dadır (<see cref="CredentialFormats.MatchesHash"/>;
    /// içerik <see cref="CryptographicOperations.FixedTimeEquals"/> ile karşılaştırılır): SPI'nin proxy key karşılaştırması
    /// da onu çağırır.
    /// </summary>
    public static bool Matches(ReadOnlySpan<char> secret, string hash) => CredentialFormats.MatchesHash(secret, hash);

    /// <summary>Kimlik bilgisi id'si biçimi: 32 küçük harf hex (<see cref="CredentialFormats.IsLowerHexId"/>).</summary>
    internal static bool IsCredentialId(string? value) => value is not null && CredentialFormats.IsLowerHexId(value);

    /// <summary>Özet biçimi: <c>s1:</c> ve 43 base64url karakter (<see cref="CredentialFormats.IsHashFormat"/>).</summary>
    internal static bool IsHashFormat(string? value) => value is not null && CredentialFormats.IsHashFormat(value);

    private static void ThrowIfNotCredentialId(string id)
    {
        if (!IsCredentialId(id))
        {
            throw new ArgumentException("The credential id must be 32 lowercase hexadecimal characters.", nameof(id));
        }
    }
}
