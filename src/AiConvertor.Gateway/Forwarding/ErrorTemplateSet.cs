using AiConvertor.Core.Configuration;
using AiConvertor.Core.Errors;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// Bir hata yanıtının şablon seçimi (FR-4.6 çekirdeği, docs/hata-kodlari.md "Seçim sırası ve kapsam"): proxy[kod] →
/// sistem geneli[kod] → proxy[default] → sistem geneli[default] → yerleşik JSON gövdesi. Sıra derlemede birleşik bir
/// tabloya indirgenir; <see cref="Find"/> tek sözlük aramasıdır. Değişmezdir ve proxy'nin endpoint'lerince paylaşılır.
/// </summary>
internal sealed class ErrorTemplateSet
{
    private const string DefaultKey = "default";

    private readonly Dictionary<string, CompiledErrorTemplate> _byCode;
    private readonly CompiledErrorTemplate? _default;

    private ErrorTemplateSet(Dictionary<string, CompiledErrorTemplate> byCode, CompiledErrorTemplate? fallbackTemplate)
    {
        _byCode = byCode;
        _default = fallbackTemplate;
    }

    /// <summary>Şablonsuz set; her kod için yerleşik gövde yazılır.</summary>
    public static ErrorTemplateSet Empty { get; } = new(new Dictionary<string, CompiledErrorTemplate>(StringComparer.Ordinal), null);

    /// <summary>
    /// <paramref name="templates"/>'i <paramref name="fallback"/>'in (sistem geneli set) üstüne kurar. Girdi boşsa
    /// fallback örneği, o da yoksa <see cref="Empty"/> aynen döner.
    /// </summary>
    /// <exception cref="InvalidOperationException">Doğrulanmış bir şablon ayrıştırılamadı.</exception>
    public static ErrorTemplateSet Create(IReadOnlyDictionary<string, ErrorTemplate> templates,
        ErrorTemplateSet? fallback = null)
    {
        ArgumentNullException.ThrowIfNull(templates);
        fallback ??= Empty;
        if (templates.Count == 0)
        {
            return fallback;
        }

        // Kod başına şablon her default'tan önce gelir: proxy'nin default'u sistem genelinin kod şablonunu ezmez.
        var byCode = new Dictionary<string, CompiledErrorTemplate>(fallback._byCode, StringComparer.Ordinal);
        var fallbackTemplate = fallback._default;
        foreach (var (key, template) in templates)
        {
            if (!CompiledErrorTemplate.TryParse(template.Body, template.ContentType, out var compiled, out _))
            {
                // Doğrulayıcı aynı ayrıştırıcıyı kullanır; buraya ulaşmak iki kural arasında ayrışma demektir.
                throw new InvalidOperationException("A validated error template could not be parsed.");
            }

            if (string.Equals(key, DefaultKey, StringComparison.Ordinal))
            {
                fallbackTemplate = compiled;
            }
            else
            {
                byCode[key] = compiled;
            }
        }

        return new ErrorTemplateSet(byCode, fallbackTemplate);
    }

    /// <summary>Kodun şablonunu döndürür; null ise yerleşik JSON gövdesi yazılır.</summary>
    public CompiledErrorTemplate? Find(string code) =>
        _byCode.TryGetValue(code, out var template) ? template : _default;
}
