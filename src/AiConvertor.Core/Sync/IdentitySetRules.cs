using System.Text.Json;
using AiConvertor.Core.Configuration;

namespace AiConvertor.Core.Sync;

/// <summary>
/// Kimlik kümesinin ve <c>/v1</c> kimlik kaynaklarının (tüketici, kimlik bilgisi, imza anahtarı) ortak kuralları.
/// Identity, Api.Contracts ve ControlPlane değerleri buradan alır; değerler başka yerde yazılmaz.
/// </summary>
/// <remarks>
/// Sınırlar kimlik kümesini <see cref="SyncProtocol.MaxIdentitySetBytes"/> (16 MiB) altında tutar. Kaba hesap:
/// 5 000 tüketici × 15 kimlik bilgisi × ~130 bayt ≈ 9,8 MB.
/// </remarks>
public static class IdentitySetRules
{
    /// <summary>Kimlik kümesi JSON'unun şema sürümü.</summary>
    public const int SchemaVersion = 1;

    /// <summary>Kurulum genelinde ve bir kümede en çok tüketici sayısı.</summary>
    public const int MaxConsumers = 5_000;

    /// <summary>Tüketici, ortam ve kimlik bilgisi türü başına en çok kimlik bilgisi sayısı.</summary>
    public const int MaxCredentialsPerType = 5;

    /// <summary>Ortam başına en çok imza anahtarı sayısı (etkin ve bir önceki).</summary>
    public const int MaxSigningKeys = 2;

    /// <summary>İstemci kimlik bilgisinin erişim token'ı ömrünün alt sınırı (saniye).</summary>
    public const int MinTokenTtlSeconds = 60;

    /// <summary>İstemci kimlik bilgisinin erişim token'ı ömrünün üst sınırı (saniye, 24 sa).</summary>
    public const int MaxTokenTtlSeconds = 86_400;

    /// <summary>Ömür verilmediğinde kullanılan erişim token'ı ömrü (saniye, 1 sa).</summary>
    public const int DefaultTokenTtlSeconds = 3_600;

    /// <summary>Erişim token'larının imza algoritması (JWS <c>alg</c>).</summary>
    public const string SigningAlgorithm = "ES256";

    /// <summary>API anahtarı kimlik bilgisi türü.</summary>
    public const string ApiKeyCredential = "api_key";

    /// <summary>Basic kullanıcı adı ve parola kimlik bilgisi türü.</summary>
    public const string BasicCredential = "basic";

    /// <summary>OAuth2 istemcisi (<c>client_credentials</c>) kimlik bilgisi türü.</summary>
    public const string ClientCredential = "client";

    /// <summary>Tüm kimlik bilgisi türleri, bu sırayla.</summary>
    public static IReadOnlyList<string> CredentialTypes { get; } = [ApiKeyCredential, BasicCredential, ClientCredential];

    /// <summary>
    /// Kimlik kümesi JSON'unun kök <c>environment</c> ve <c>generation</c> alanlarını okur; kümenin geri kalanını
    /// doğrulamaz (tam doğrulama etkinleştiricidedir, docs/kimlik.md "Doğrulama kuralları"). Girdi
    /// <see cref="SyncProtocol.MaxIdentitySetBytes"/>'ı aşıyorsa, geçerli JSON değilse ya da kökü nesne değilse, iki
    /// alandan biri eksik ya da yinelenmişse, <c>environment</c> kimlik kuralına (<see cref="ConfigNames.IsIdentifier"/>)
    /// uyan bir dize ya da <c>generation</c> 1 ya da daha büyük bir tam sayı değilse false döner; bu durumda
    /// <paramref name="environment"/> boş, <paramref name="generation"/> 0'dır. Alan adları büyük/küçük harf duyarlıdır.
    /// </summary>
    public static bool TryReadHeader(ReadOnlySpan<byte> json, out string environment, out long generation)
    {
        environment = string.Empty;
        generation = 0;
        if (json.Length > SyncProtocol.MaxIdentitySetBytes)
        {
            return false;
        }

        string? readEnvironment = null;
        long? readGeneration = null;
        try
        {
            // Varsayılan seçenekler yorumu, sondaki virgülü ve baştaki BOM'u reddeder (okuyucunun 2. kuralı).
            var reader = new Utf8JsonReader(json);
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return false;
            }

            while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
            {
                if (reader.ValueTextEquals("environment"u8))
                {
                    // Yinelenen alan iki farklı başlık okumasına izin verirdi; okuyucu da reddeder.
                    if (readEnvironment is not null || !reader.Read() || reader.TokenType != JsonTokenType.String)
                    {
                        return false;
                    }

                    readEnvironment = reader.GetString();
                }
                else if (reader.ValueTextEquals("generation"u8))
                {
                    // TryGetInt64 kesirli ve üslü sayıyı reddeder.
                    if (readGeneration is not null || !reader.Read() || reader.TokenType != JsonTokenType.Number
                        || !reader.TryGetInt64(out var value))
                    {
                        return false;
                    }

                    readGeneration = value;
                }
                else
                {
                    reader.Skip();
                }
            }

            // Kök nesneden sonra yalnız boşluk olabilir; başka içerik Read'de JsonException verir.
            if (reader.TokenType != JsonTokenType.EndObject || reader.Read())
            {
                return false;
            }
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return false;
        }

        if (!ConfigNames.IsIdentifier(readEnvironment) || readGeneration is not >= 1)
        {
            return false;
        }

        environment = readEnvironment;
        generation = readGeneration.Value;
        return true;
    }
}
