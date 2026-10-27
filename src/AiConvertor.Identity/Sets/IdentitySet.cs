using System.Globalization;
using System.Text.Json.Serialization;
using AiConvertor.Core.Sync;

namespace AiConvertor.Identity.Sets;

/// <summary>
/// Bir ortamın kimlik kümesi (docs/kimlik.md "Kimlik kümesi"): o ortamda kimlik bilgisi olan tüketiciler ve ortamın imza
/// anahtarları. CP bileştirir, Worker etkinleştirir; JSON biçimi <see cref="IdentitySetSerializer"/>'dadır.
/// </summary>
/// <remarks><see cref="ToString"/> yalnız kimlikleri yazar; özet ve anahtar içermez.</remarks>
public sealed class IdentitySet
{
    // JSON'daki sürüm alanı genel API'de yoktur: okuyucu denetler, yazıcı her zaman geçerli sürümü yazar.
    [JsonInclude]
    [JsonRequired]
    [JsonPropertyOrder(-1)]
    internal int SchemaVersion { get; init; } = IdentitySetRules.SchemaVersion;

    /// <summary>Kümenin ortamı.</summary>
    public required string Environment { get; init; }

    /// <summary>Ortamın kimlik nesli (≥ 1).</summary>
    public required long Generation { get; init; }

    /// <summary>Bu ortamda en az bir kimlik bilgisi olan tüketiciler.</summary>
    public required IReadOnlyList<IdentitySetConsumer> Consumers { get; init; }

    /// <summary>Ortamın imza anahtarları: en çok biri etkin, biri pasif.</summary>
    public required IReadOnlyList<SigningKeyEntry> SigningKeys { get; init; }

    public override string ToString() => string.Create(
        CultureInfo.InvariantCulture,
        $"IdentitySet(environment={Environment}, generation={Generation}, consumers={Consumers.Count}, signing_keys={SigningKeys.Count})");
}

/// <summary>Kümedeki bir tüketici ve onun bu ortamdaki kimlik bilgileri. Tüketici ortamlar üstüdür (K-028 (b)).</summary>
public sealed class IdentitySetConsumer
{
    /// <summary>Tüketici id'si; Basic kimlik doğrulamada kullanıcı adıdır.</summary>
    public required string Id { get; init; }

    /// <summary>Tüketicinin bu ortamdaki kimlik bilgileri (en az bir).</summary>
    public required IReadOnlyList<ConsumerCredential> Credentials { get; init; }

    public override string ToString() =>
        string.Create(CultureInfo.InvariantCulture, $"IdentitySetConsumer(id={Id}, credentials={Credentials.Count})");
}

/// <summary>Ortama bağlı bir kimlik bilgisi: tür ve secret özeti. Secret'ın kendisi hiçbir yerde saklanmaz.</summary>
public sealed class ConsumerCredential
{
    /// <summary>Kimlik bilgisi id'si: 32 küçük harf hex.</summary>
    public required string Id { get; init; }

    /// <summary>Tür: <see cref="IdentitySetRules.CredentialTypes"/>'tan biri.</summary>
    public required string Type { get; init; }

    /// <summary>Secret özeti: <c>s1:</c> ve 43 base64url karakter.</summary>
    public required string Hash { get; init; }

    /// <summary>Erişim token'ı ömrü (saniye); yalnız <c>client</c> türünde bulunur.</summary>
    public int? TokenTtlSeconds { get; init; }

    public override string ToString() => $"ConsumerCredential(id={Id}, type={Type})";
}

/// <summary>
/// Ortamın bir imza anahtarı. Etkin anahtar yalnız özel anahtarı (PKCS#8), pasif anahtar yalnız genel anahtarı (SPKI)
/// taşır; değerler standart base64'tür.
/// </summary>
public sealed class SigningKeyEntry
{
    /// <summary>Anahtar kimliği: 16 küçük harf hex.</summary>
    public required string Kid { get; init; }

    /// <summary>Token imzalayan etkin anahtar mı.</summary>
    public required bool Active { get; init; }

    /// <summary>Etkin anahtarın PKCS#8 özel anahtarı (base64); pasif anahtarda yoktur.</summary>
    public string? PrivateKey { get; init; }

    /// <summary>Pasif anahtarın SPKI genel anahtarı (base64); etkin anahtarda yoktur.</summary>
    public string? PublicKey { get; init; }

    public override string ToString() => $"SigningKeyEntry(kid={Kid}, active={(Active ? "true" : "false")})";
}
