using System.Text;
using System.Text.Json.Serialization;

namespace AiConvertor.Core.Configuration;

/// <summary>
/// Koşul ağacının bir düğümü (FR-4.5, FR-2.9; K-043 (a)). Düğüm ya gruptur (<see cref="All"/>, <see cref="Any"/>,
/// <see cref="Not"/>) ya da yapraktır (<see cref="Source"/>, <see cref="Operator"/> ve işlenen). Tip yalnız biçimi taşır.
/// Null alan ve <c>false</c> yazılmaz; yazım sırası bildirim sırasıdır.
/// </summary>
public sealed record ConditionSettings
{
    /// <summary>Çocukların hepsi tutmalıdır.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<ConditionSettings>? All { get; init; }

    /// <summary>Çocuklardan biri tutmalıdır.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<ConditionSettings>? Any { get; init; }

    /// <summary>Çocuk tutmamalıdır.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ConditionSettings? Not { get; init; }

    /// <summary>Yaprağın okuduğu değer.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ConditionSource? Source { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ConditionOperator? Operator { get; init; }

    /// <summary>Başlığın ya da sorgu parametresinin adı.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Name { get; init; }

    /// <summary>Gövde alanının JSON Pointer'ı (RFC 6901).</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Pointer { get; init; }

    /// <summary>Tek değerli işlecin işleneni.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Value { get; init; }

    /// <summary><c>in</c> ve <c>cidr</c> işleçlerinin işlenenleri.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<string>? Values { get; init; }

    /// <summary><c>matches</c> işlecinin düzenli ifadesi.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Pattern { get; init; }

    /// <summary>Karşılaştırmanın büyük/küçük harf duyarsız yapılması; <c>false</c> iken yazılmaz.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool IgnoreCase { get; init; }

    /// <summary>Zaman aralığının başladığı günler; null ise her gün.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<ConditionDay>? Days { get; init; }

    /// <summary>Zaman aralığının başı (<c>HH:mm</c>, dahil); null ise bütün gün.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? From { get; init; }

    /// <summary>Zaman aralığının sonu (<c>HH:mm</c>, hariç); null ise bütün gün.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? To { get; init; }

    /// <summary>Zaman aralığının dilimi; null ise <c>UTC</c>.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? TimeZone { get; init; }

    // MR-11: çözülmüş işlenen, ad ve desen metne girmez. Kural burada olmalıdır: koşulu taşıyan düz record'lar
    // (ErrorHandlingSettings, ApiProxy) kendi ToString çıktılarına bu metni ekler.
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Source = ").Append(Source?.ToString()).Append(", Operator = ").Append(Operator?.ToString());
        return true;
    }
}
