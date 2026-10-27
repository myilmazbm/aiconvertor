using System.Collections.Frozen;
using System.Text.Json;
using AiConvertor.Console.Components.Pages.Deployments;
using AiConvertor.Console.Components.Pages.Workers;
using AiConvertor.Console.Components.Shared;
using AiConvertor.Console.Hosting;

namespace AiConvertor.Console.Text;

/// <summary>
/// İsteğin dil kataloğu (FR-20.7; K-037 (f)): görünen her metin <c>Text/tr.json</c> ya da <c>Text/en.json</c>'dan gelir.
/// Kapsam başına tek örnektir; dili konsolun kültür ara katmanı seçer (<see cref="ConsoleCulture"/>), seçilmezse
/// <see cref="DefaultCulture"/>'dır.
/// </summary>
/// <remarks>
/// Katalog düz bir JSON nesnesidir: anahtar <c>[a-z0-9_.-]+</c>, değer boş olmayan metindir; iki dosyanın anahtar kümesi
/// eşittir (Console.Tests). Anahtarı çalışma anında kurulan metinlerin önekleri <see cref="DynamicPrefixes"/>'tedir; her
/// önekin anahtar kümesi kaynağıyla testte eşlenir.
/// </remarks>
internal sealed class ConsoleText
{
    /// <summary>Türkçe dil etiketi.</summary>
    internal const string Turkish = "tr";

    /// <summary>İngilizce dil etiketi.</summary>
    internal const string English = "en";

    /// <summary>Hiçbir ölçüt dil seçmezse kullanılan dil.</summary>
    internal const string DefaultCulture = English;

    /// <summary>
    /// Anahtarı çalışma anında kurulan metinlerin önekleri: <c>error.page.&lt;durum&gt;</c>
    /// (<see cref="ConsoleExceptionMiddleware.PageStatuses"/>), <c>error.&lt;kod&gt;</c> (küçük harfli
    /// <c>ManagementErrors</c> kodu, ör. <c>error.err-602</c>; <see cref="ProblemView.TitlePrefix"/>) ve T-M8-10'un
    /// Worker etiketleri: <c>deployment.status.</c>, <c>worker.result.</c> (<see cref="RevisionResults"/>),
    /// <c>worker.status.</c> ve <c>worker.reason.</c> (<see cref="Workers"/>).
    /// </summary>
    internal static readonly IReadOnlyList<string> DynamicPrefixes =
    [
        ConsoleExceptionMiddleware.PageTextPrefix, ProblemView.TitlePrefix, RevisionResults.StatusPrefix,
        RevisionResults.ResultPrefix, Workers.StatusPrefix, Workers.ReasonPrefix,
    ];

    private static readonly Lazy<FrozenDictionary<string, string>> TurkishCatalog = new(() => Load(Turkish));

    private static readonly Lazy<FrozenDictionary<string, string>> EnglishCatalog = new(() => Load(English));

    private FrozenDictionary<string, string> _catalog = EnglishCatalog.Value;

    /// <summary>Seçili dil: <see cref="Turkish"/> ya da <see cref="English"/>; <c>&lt;html lang&gt;</c> değeridir.</summary>
    internal string Culture { get; private set; } = DefaultCulture;

    /// <summary>Seçili dildeki metin.</summary>
    /// <exception cref="KeyNotFoundException">Anahtar katalogda yok (programlama hatası; testler yakalar).</exception>
    internal string this[string key] => _catalog.TryGetValue(key, out var text)
        ? text
        : throw new KeyNotFoundException($"Console text key '{key}' is not in the {Culture} catalog.");

    /// <summary>Dili seçer.</summary>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="culture"/> <c>tr</c> ya da <c>en</c> değil.</exception>
    internal void Select(string culture)
    {
        _catalog = Catalog(culture);
        Culture = culture;
    }

    /// <summary>Bir dilin bütün kataloğu (testler anahtar kümelerini karşılaştırır).</summary>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="culture"/> <c>tr</c> ya da <c>en</c> değil.</exception>
    internal static FrozenDictionary<string, string> Catalog(string culture) => culture switch
    {
        Turkish => TurkishCatalog.Value,
        English => EnglishCatalog.Value,
        _ => throw new ArgumentOutOfRangeException(nameof(culture), culture, "Unknown console culture."),
    };

    // Değeri metin olmayan ya da yinelenen anahtar katalogu bozuk yapar: istisna, gömülü kaynak düzeltilene dek kalır.
    private static FrozenDictionary<string, string> Load(string culture)
    {
        using var document = JsonDocument.Parse(ConsoleAssets.Catalog(culture));
        var entries = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var property in document.RootElement.EnumerateObject())
        {
            entries.Add(property.Name, property.Value.GetString()
                ?? throw new InvalidDataException($"Console text key '{property.Name}' has no text."));
        }

        return entries.ToFrozenDictionary(StringComparer.Ordinal);
    }
}
