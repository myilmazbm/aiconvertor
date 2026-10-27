using System.Text;
using System.Text.Json;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Security;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Documents;

/// <summary>
/// Bir proxy'nin bir ortamdaki anahtarı (kind <see cref="DocumentKinds.ProxyKey"/>, ortam ortam adı, id proxy kimliği;
/// sürüm <see cref="DocumentKinds.CurrentVersion"/>; FR-1.4, K-034). Secret saklanmaz; belge yalnız <c>s1</c> özetini
/// taşır (K-028 (c)). Belge proxy taslağından ayrıdır: taslağın ETag'i anahtar işlemlerinden etkilenmez.
/// <see cref="object.ToString"/> özeti yazmaz.
/// </summary>
internal sealed record ProxyKeyDocument
{
    /// <summary><see cref="ClientId"/>'nin öneki; tek tanımı Core'dadır (<see cref="CredentialFormats.ProxyKeyClientIdPrefix"/>).</summary>
    internal const string ClientIdPrefix = CredentialFormats.ProxyKeyClientIdPrefix;

    /// <summary><see cref="ClientIdPrefix"/> ve 32 küçük harf hex.</summary>
    public required string ClientId { get; init; }

    /// <summary>Secret'ın <c>CredentialSecrets.Hash</c> özeti: <c>s1:</c> ve 43 base64url karakter.</summary>
    public required string SecretHash { get; init; }

    /// <summary>Anahtarın ilk üretildiği zaman; yenileme korur.</summary>
    public required DateTimeOffset CreatedAt { get; init; }

    /// <summary>Son yenileme zamanı; anahtar hiç yenilenmediyse yoktur.</summary>
    public DateTimeOffset? RotatedAt { get; init; }

    public string ToJson() => JsonSerializer.Serialize(this, ControlPlaneJsonContext.Default.ProxyKeyDocument);

    /// <summary>Snapshot'taki <c>proxies[].proxy_key</c> değeri: <c>client_id</c> ve özet.</summary>
    public ProxyKeySettings ToSettings() => new() { ClientId = ClientId, SecretHash = SecretHash };

    /// <summary>
    /// Belgeyi katı okur. Sürüm farklıysa, JSON bozuksa ya da <c>client_id</c> veya özet biçim dışıysa fırlatır
    /// (fail-closed, istekte 500); mesaj belge içeriğini taşımaz.
    /// </summary>
    public static ProxyKeyDocument Read(StoredDocument document, ILogger logger)
    {
        DocumentKinds.EnsureSchemaVersion(document, DocumentKinds.CurrentVersion, logger);
        var content = JsonSerializer.Deserialize(document.Json, ControlPlaneJsonContext.Default.ProxyKeyDocument)
            ?? throw new JsonException("The proxy key document is null.");
        return CredentialFormats.IsProxyKeyClientId(content.ClientId)
            && CredentialFormats.IsHashFormat(content.SecretHash)
                ? content
                : throw new JsonException("The proxy key document is not valid.");
    }

    // Özet çevrimdışı tahmin denemesine malzeme olur; ToString yalnız client_id'yi yazar.
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("ClientId = ").Append(ClientId);
        return true;
    }
}
