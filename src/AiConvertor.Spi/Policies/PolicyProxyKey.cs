using AiConvertor.Core.Security;

namespace AiConvertor.Spi.Policies;

/// <summary>
/// Proxy'nin anahtarı (FR-1.4, K-034 (g)): <see cref="PolicyCreateContext.ProxyKey"/> ile verilir; değerleri Gateway
/// snapshot'ın <c>proxies[].proxy_key</c>'inden eşler. Secret'ın kendisi taşınmaz, yalnız özeti taşınır.
/// </summary>
/// <remarks>
/// Konumsal record değil, <c>required init</c> özellikli sealed sınıftır: kurucu ve <c>Deconstruct</c> imzası sonradan
/// isteğe bağlı <c>init</c> özelliği eklenince değişmez. Varsayılan <see cref="object.ToString"/> yalnız tip adını döndürür;
/// özet çevrimdışı tahmin denemesine malzeme olacağı için yazılmaz.
/// </remarks>
public sealed class PolicyProxyKey
{
    /// <summary>Anahtarın kimliği: <c>pk-</c> ve 32 küçük harf hex.</summary>
    public required string ClientId { get; init; }

    /// <summary>Secret'ın özeti: <c>s1:</c> ve 43 base64url karakter (K-028 (c)).</summary>
    public required string SecretHash { get; init; }

    /// <summary>
    /// İstemcinin sunduğu kimlik bilgisi bu anahtar mı (SPI 1.5, K-034 (g) notu). <paramref name="clientId"/>
    /// <see cref="ClientId"/>'ye ordinal eşit, <paramref name="secret"/>'ın özeti <see cref="SecretHash"/>'e eşit olmalıdır.
    /// Özeti ürün hesaplar ve sabit zamanda (<c>CryptographicOperations.FixedTimeEquals</c>) karşılaştırır: eklenti özet
    /// biçimini bilmez. Tanınmayan önekli (ör. <c>s2:</c>) ya da biçimsiz özette sonuç her secret için false'tur
    /// (fail-closed).
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="clientId"/> ya da <paramref name="secret"/> null.</exception>
    public bool Matches(string clientId, string secret)
    {
        ArgumentNullException.ThrowIfNull(clientId);
        ArgumentNullException.ThrowIfNull(secret);

        // Özet client_id uymasa da hesaplanır; client_id gizli değildir ve ordinal karşılaştırılır.
        var secretMatches = CredentialFormats.MatchesHash(secret, SecretHash);
        return secretMatches & string.Equals(clientId, ClientId, StringComparison.Ordinal);
    }
}
