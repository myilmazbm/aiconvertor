using SharpYaml;
using SharpYaml.Events;

namespace AiConvertor.ControlPlane.Proxies;

/// <summary>Ön taramanın (YAML ya da JSON) sonucu.</summary>
internal enum PreScanResult
{
    /// <summary>Belge sınırların içinde; ayrıştırıcıya verilebilir.</summary>
    Accepted,

    /// <summary>İç içelik <see cref="YamlPreScanner.MaxDepth"/>'i aşıyor.</summary>
    TooDeep,

    /// <summary>Bir düğüm çapa taşıyor ya da belgede alias var.</summary>
    Anchor,

    /// <summary>Sözdizimi hatası.</summary>
    SyntaxError,

    /// <summary>Düğüm sayısı <see cref="ProxyImporter.MaxNodes"/>'u aşıyor (T-M9e-04, 4G-6).</summary>
    TooManyNodes,
}

/// <summary>
/// YAML belgesini OpenAPI ayrıştırıcısından önce tarar (T-M4-10 "Ön tarama"). SharpYaml'ın olay ayrıştırıcısı
/// (Microsoft.OpenApi.YamlReader'ın YAML motoru) kullanılır: temsil modeli kurulmaz ve ayrıştırıcı yinelemeli değil,
/// durum makinesidir. Böylece derin iç içelik yığını taşırmaz; çapa ve alias ise ağaç kurulmadan reddedilir (alias
/// bombası). El yazımı karakter tarayıcısı kullanılmaz: tırnak ve blok skaler bağlamını dilbilgisine tam uymadan izleyemez.
/// </summary>
internal static class YamlPreScanner
{
    /// <summary>İzin verilen en büyük sequence ve mapping iç içeliği.</summary>
    internal const int MaxDepth = 64;

    /// <summary>
    /// Olay akışını baştan sona okur; ilk sınır aşımında durur. Derinliği yalnız sequence ve mapping başlangıçları ve
    /// bitişleri değiştirir. Çapa taşıyan herhangi bir düğüm ve her alias olayı <see cref="PreScanResult.Anchor"/>'dır.
    /// Her <see cref="Scalar"/>, <see cref="MappingStart"/> ve <see cref="SequenceStart"/> olayı bir düğümdür (anahtarlar
    /// ve karmaşık anahtarlar dahil); <see cref="ProxyImporter.MaxNodes"/>'u aşan sayı
    /// <see cref="PreScanResult.TooManyNodes"/>'dır.
    /// </summary>
    public static PreScanResult Scan(TextReader reader) => Scan(reader, out _);

    /// <summary>
    /// <see cref="Scan(TextReader)"/>; <paramref name="nodes"/> taramanın durduğu yere dek sayılan düğümdür (testler ve
    /// T-M9e-04 KK-1'in kayıt sayıları).
    /// </summary>
    public static PreScanResult Scan(TextReader reader, out int nodes)
    {
        ArgumentNullException.ThrowIfNull(reader);

        // Ayrıştırıcının kendi derinlik sınırı bir fazladır: aşım önce buradaki sayaçta görülür ve sözdizimi hatasından
        // ayrılır. Onun sınırı yalnız ikinci bir güvencedir.
        var parser = Parser.CreateParser(reader, MaxDepth + 1);
        var depth = 0;
        nodes = 0;
        try
        {
            while (parser.MoveNext())
            {
                var current = parser.Current;
                if (current is AnchorAlias or NodeEvent { Anchor: not null })
                {
                    return PreScanResult.Anchor;
                }

                if (current is SequenceStart or MappingStart)
                {
                    if (++depth > MaxDepth)
                    {
                        return PreScanResult.TooDeep;
                    }
                }
                else if (current is SequenceEnd or MappingEnd)
                {
                    depth--;
                }

                if ((current is Scalar or SequenceStart or MappingStart) && ++nodes > ProxyImporter.MaxNodes)
                {
                    return PreScanResult.TooManyNodes;
                }
            }
        }
        catch (YamlException)
        {
            return PreScanResult.SyntaxError;
        }

        return PreScanResult.Accepted;
    }
}
