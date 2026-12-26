using System.Collections.ObjectModel;
using System.Text;
using System.Text.Json.Serialization;

namespace AiConvertor.Core.Configuration;

// Ortamın TLS malzemesi (K-031 (a)). Sözlükler ConfigSnapshot'taki gibi init'te ordinal sıralı salt okunur kopyaya
// çevrilir; nesne varsa daima yazılırlar (boşsa {}). Kurallar docs/snapshot-bicimi.md "environment.tls"tedir.

/// <summary>
/// Ortamın TLS malzemesi: adlandırılmış keystore'lar ve truststore'lar, HTTPS dinleyicisinin keystore'u ve istemci
/// sertifikası kipi.
/// </summary>
public sealed record TlsSettings
{
    private readonly IReadOnlyDictionary<string, KeystoreSettings> _keystores =
        ReadOnlyDictionary<string, KeystoreSettings>.Empty;

    private readonly IReadOnlyDictionary<string, string> _truststores = ReadOnlyDictionary<string, string>.Empty;

    /// <summary>Ad → keystore (zincir ve özel anahtar başvurusu).</summary>
    public IReadOnlyDictionary<string, KeystoreSettings> Keystores
    {
        get => _keystores;
        init => _keystores = OrdinalDictionary.Copy(value);
    }

    /// <summary>Ad → güven paketi PEM'i (yalnız <c>CERTIFICATE</c> blokları).</summary>
    public IReadOnlyDictionary<string, string> Truststores
    {
        get => _truststores;
        init => _truststores = OrdinalDictionary.Copy(value);
    }

    /// <summary>HTTPS trafik dinleyicisinin kullandığı keystore'un adı; null ise atanmamıştır.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ServerCertificate { get; init; }

    // Enum alanı nesne varsa daima yazılır.
    public ClientCertificateMode ClientCertificateMode { get; init; }
}

/// <summary>
/// Bir keystore: PEM zinciri (ilk sertifika yapraktır) ve özel anahtarı taşıyan değişkene <c>${AD}</c> başvurusu. Anahtar
/// alanı yerinde çözülmez; değer snapshot'ın <c>variables</c>'ından okunur (K-031 (b)).
/// </summary>
public sealed record KeystoreSettings
{
    public required string CertificateChain { get; init; }

    public required string PrivateKey { get; init; }

    // Doğrulanmamış belgede başvuru yerine anahtarın kendisi yazılmış olabilir; ToString onu yazmaz.
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("CertificateChain = ").Append(CertificateChain);
        return true;
    }
}
