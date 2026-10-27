using System.Text;

namespace AiConvertor.Core.Configuration;

/// <summary>
/// Proxy'nin (proxy, ortam) başına anahtarı (FR-1.4, K-034): <c>client_id</c> ve secret'ın <c>s1</c> özeti. Kontrol
/// düzlemi dağıtımda doldurur; bağımsız modda işletmeci yazar. Secret'ın kendisi snapshot'a girmez. Kurallar
/// docs/snapshot-bicimi.md "<c>proxies[].proxy_key</c>"tedir.
/// </summary>
public sealed record ProxyKeySettings
{
    /// <summary>
    /// Anahtarı kullanan politikanın tür adı (K-034 (h)). Tür adının tek tanımıdır: Policies'in fabrikası ve kontrol
    /// düzleminin dağıtım denetimi buna başvurur (7M2-6).
    /// </summary>
    public const string PolicyType = "proxy-key";

    /// <summary><c>pk-</c> ve 32 küçük harf hex.</summary>
    public required string ClientId { get; init; }

    /// <summary>Secret'ın özeti: <c>s1:</c> ve 43 base64url karakter.</summary>
    public required string SecretHash { get; init; }

    // Özet çevrimdışı tahmin denemesine malzeme olur; ToString yalnız client_id'yi yazar (PolicyDefinition emsali).
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("ClientId = ").Append(ClientId);
        return true;
    }
}
