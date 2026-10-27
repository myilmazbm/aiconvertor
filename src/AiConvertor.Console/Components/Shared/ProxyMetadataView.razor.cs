using System.Text.Json;
using Microsoft.AspNetCore.Components;

namespace AiConvertor.Console.Components.Shared;

/// <summary>
/// Proxy'nin meta verisi özeti (T-M8-09 Tasarım 2; FR-1.4): açıklama, kategoriler, kullanım ve paylaşım tipi. İstemci
/// gevşek okur (K-004): proxy yanıt metninden yalnız <c>metadata</c> nesnesi <see cref="JsonDocument"/> ile okunur; öteki
/// alanlar, bilinmeyen alt alanlar ve tipi beklenenden farklı değerler yok sayılır. Metin okunamazsa, <c>metadata</c>
/// yoksa, nesne değilse ya da gösterilecek alanı yoksa bileşen boş kalır. Kullanım ve paylaşım etiketleri katalogdandır;
/// bilinmeyen değer veri olarak ham gösterilir.
/// </summary>
public partial class ProxyMetadataView
{
    /// <summary>Proxy'nin yanıt metni (<c>GET /v1/proxies/{id}</c> gövdesi); null ya da boş olabilir.</summary>
    [Parameter]
    public string? Text { get; set; }

    private ProxyMetadataSummary? Summary { get; set; }

    /// <summary>Metnin meta verisi özeti; gösterilecek alan yoksa null.</summary>
    internal static ProxyMetadataSummary? Read(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return null;
        }

        try
        {
            using var document = JsonDocument.Parse(text);
            if (document.RootElement.ValueKind != JsonValueKind.Object
                || !document.RootElement.TryGetProperty("metadata", out var metadata)
                || metadata.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            IReadOnlyList<string> categories = metadata.TryGetProperty("categories", out var list)
                && list.ValueKind == JsonValueKind.Array
                    ? [.. list.EnumerateArray().Where(c => c.ValueKind == JsonValueKind.String).Select(c => c.GetString()!)]
                    : [];
            var summary = new ProxyMetadataSummary(StringValue(metadata, "description"), categories,
                StringValue(metadata, "usage"), StringValue(metadata, "sharing"));
            return summary is { Description: null, Categories.Count: 0, Usage: null, Sharing: null } ? null : summary;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    protected override void OnParametersSet() => Summary = Read(Text);

    private static string? StringValue(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private string UsageText(string usage) => usage switch
    {
        "publisher" => T["proxy.usage.publisher"],
        "consumer" => T["proxy.usage.consumer"],
        _ => usage,
    };

    private string SharingText(string sharing) => sharing switch
    {
        "internal" => T["proxy.sharing.internal"],
        "external" => T["proxy.sharing.external"],
        _ => sharing,
    };
}

/// <summary>Meta verisinin gösterilen alanları; okunamayan alan null ya da boştur.</summary>
internal sealed record ProxyMetadataSummary(string? Description, IReadOnlyList<string> Categories, string? Usage,
    string? Sharing);
