using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AiConvertor.Core.Configuration;

/// <summary>Politika tanımı: kök listede global tanım, proxy ya da endpoint listesinde yerel politika.</summary>
public sealed record PolicyDefinition
{
    // Paylaşılan boş nesne: bağımsız bir belgeye klonlanır, dispose edilecek kaynağı yoktur.
    private static readonly JsonElement EmptyConfig = CreateEmptyConfig();

    private readonly JsonElement _config = EmptyConfig;

    public required string Id { get; init; }

    public required string Type { get; init; }

    // JSON'da bulunmayan config için kaynak üreteci default (Undefined) geçirir; boş nesneye çevrilir. Her JSON değeri
    // okunur, nesne olmayanı doğrulayıcı reddeder (docs/politikalar.md).
    public JsonElement Config
    {
        get => _config;
        init => _config = value.ValueKind == JsonValueKind.Undefined ? EmptyConfig : value;
    }

    /// <summary>Politikanın çalışma koşulu (FR-4.5, K-043); null ise politika her istekte çalışır ve alan yazılmaz.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ConditionSettings? Condition { get; init; }

    // Çözülmüş config secret, çözülmüş koşul değişken değeri taşıyabilir; ToString yalnız kimliği ve türü yazar.
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Id = ").Append(Id).Append(", Type = ").Append(Type);
        return true;
    }

    private static JsonElement CreateEmptyConfig()
    {
        using var document = JsonDocument.Parse("{}");
        return document.RootElement.Clone();
    }
}
