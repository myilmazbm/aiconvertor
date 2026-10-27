using AiConvertor.Gateway.Hosting;
using Microsoft.Extensions.Configuration;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// Yanıt ön okumasının açma anahtarı (<c>Gateway:ResponseReadAhead:Enabled</c>; M9c planı ONAY-10 (d), T-M9c-DZ-03).
/// Varsayılanı kapalıdır: ön okuma yalnız anahtar <c>true</c> iken çalışır. Ayar süreç düzeyindedir, çünkü bütçe Worker
/// genelidir. Açık kipin koşulları, sabitleri ve bütçesi docs/snapshot-bicimi.md → "Bulkhead"tedir. Ayar iletim
/// kaydınındır (9cM-4): anahtarı <see cref="GatewayServiceCollectionExtensions"/>'ın yapılandırma alan
/// <c>AddGateway</c> aşırı yüklemesi okur ve kaydeder (<c>gateway-standalone</c>, <c>worker</c> ve <c>all</c>);
/// dinleyici katmanı ve <c>control-plane</c> rolü okumaz.
/// </summary>
public sealed class ResponseReadAheadOptions
{
    internal const string Section = "Gateway:ResponseReadAhead";
    internal const string EnabledKey = Section + ":Enabled";

    internal const string InvalidValueMessage = EnabledKey + " must be true or false.";
    internal const string SectionValueMessage = Section + " must be a section, not a value.";

    // Değer yalnız Load'un denetiminden geçerek atanır: dışarıda kurulan nesne değer kuralını atlatamaz.
    internal ResponseReadAheadOptions()
    {
    }

    /// <summary>Ürün varsayılanı: ön okuma kapalı.</summary>
    public static ResponseReadAheadOptions Default { get; } = new();

    /// <summary>Ön okuma açık: koşullar tutan yanıtın gövdesi bütçe içinde tamponlanır.</summary>
    public bool Enabled { get; internal init; }

    /// <summary>
    /// <c>Gateway:ResponseReadAhead</c> bölümünü okur. Anahtar yoksa ya da değeri null ise ön okuma kapalıdır. Değer
    /// ordinal büyük/küçük harf duyarsız <c>true</c> ya da <c>false</c>'tır; anahtar adları da duyarsızdır. Başka her
    /// değer (boş dize, boşluklu yazım, <c>1</c>, <c>yes</c>), alt anahtarlı <c>Enabled</c>, bölümün kendi değeri ve
    /// bilinmeyen alt anahtar <see cref="GatewayConfigurationException"/> verir (fail-closed); ileti değeri içermez.
    /// </summary>
    public static ResponseReadAheadOptions Load(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        // Bölüme verilen değer (ör. Gateway__ResponseReadAhead=true) hiçbir şeyi açmaz; yok sayılsaydı işletmeci açık
        // sandığı bir ayarla çalışırdı.
        var section = configuration.GetSection(Section);
        if (section.Value is not null)
        {
            throw new GatewayConfigurationException(SectionValueMessage);
        }

        var enabled = false;
        foreach (var child in section.GetChildren())
        {
            if (!string.Equals(child.Path, EnabledKey, StringComparison.OrdinalIgnoreCase))
            {
                throw new GatewayConfigurationException(
                    $"{child.Path} is not a known response read-ahead key; the only key is {EnabledKey}.");
            }

            var nested = child.GetChildren().Any();
            if (child.Value is null && !nested)
            {
                continue;
            }

            // bool.TryParse boşluğu kırpardı (" true" kabul edilirdi); değer kuralı yalnız iki yazımı kabul eder.
            enabled = string.Equals(child.Value, bool.TrueString, StringComparison.OrdinalIgnoreCase);
            if (nested || (!enabled && !string.Equals(child.Value, bool.FalseString, StringComparison.OrdinalIgnoreCase)))
            {
                throw new GatewayConfigurationException(InvalidValueMessage);
            }
        }

        return new ResponseReadAheadOptions { Enabled = enabled };
    }
}
