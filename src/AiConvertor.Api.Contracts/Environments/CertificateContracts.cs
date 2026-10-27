namespace AiConvertor.Api.Contracts.Environments;

// Ortamın dağıtılmış TLS sertifikaları (FR-17.4, K-031 (g)): kaynak etkin revizyonun snapshot'ıdır. Yanıt PEM ve özel
// anahtar taşımaz. Enum benzeri alanlar dizedir (Common/ContractConstants.cs).

/// <summary><c>GET /v1/environments/{environment}/certificates</c> yanıtı.</summary>
public sealed record EnvironmentCertificateList
{
    public required string Environment { get; init; }

    /// <summary>Sertifikaların okunduğu etkin revizyon; etkin revizyon yoksa null (yazılmaz) ve liste boştur.</summary>
    public long? Revision { get; init; }

    /// <summary>Önce keystore'lar, sonra truststore'lar; her grup ordinal ad sırasıyla.</summary>
    public required IReadOnlyList<EnvironmentCertificateEntry> Items { get; init; }
}

/// <summary>Bir keystore zinciri ya da truststore paketi.</summary>
public sealed record EnvironmentCertificateEntry
{
    /// <summary><see cref="CertificateKinds"/> değerlerinden biri.</summary>
    public required string Kind { get; init; }

    /// <summary>Keystore ya da truststore adı.</summary>
    public required string Name { get; init; }

    /// <summary>Sertifikaların en erken bitişi (keystore'da yaprak ve ara sertifikalar).</summary>
    public required DateTimeOffset NotAfter { get; init; }

    /// <summary>
    /// <see cref="NotAfter"/>'a kalan tam gün: pozitifse yukarı, değilse aşağı yuvarlanır; tam bitişte 0.
    /// </summary>
    public required int RemainingDays { get; init; }

    /// <summary><see cref="CertificateExpiryStages"/> değerlerinden biri; <see cref="NotAfter"/>'a göre.</summary>
    public required string Stage { get; init; }

    /// <summary>Sertifikalar, PEM sırasıyla.</summary>
    public required IReadOnlyList<CertificateSummary> Certificates { get; init; }
}

/// <summary>Bir sertifikanın özeti; PEM ve anahtar içermez.</summary>
public sealed record CertificateSummary
{
    /// <summary>Konu ayırt edici adı (ör. <c>CN=api.example.com</c>).</summary>
    public required string Subject { get; init; }

    /// <summary>Düzenleyenin ayırt edici adı.</summary>
    public required string Issuer { get; init; }

    /// <summary>DER'in SHA-256 özeti, 64 küçük harf hex.</summary>
    public required string Sha256 { get; init; }

    public required DateTimeOffset NotBefore { get; init; }

    public required DateTimeOffset NotAfter { get; init; }
}

/// <summary>Sertifika malzemesinin türü (<see cref="EnvironmentCertificateEntry.Kind"/>).</summary>
public static class CertificateKinds
{
    public const string Keystore = "keystore";

    public const string Truststore = "truststore";

    /// <summary>Tüm türler, listedeki sırayla.</summary>
    public static IReadOnlyList<string> All { get; } = [Keystore, Truststore];
}

/// <summary>
/// Süre aşaması (<see cref="EnvironmentCertificateEntry.Stage"/>; K-031 (g)): kalan süre 30 günden uzunsa
/// <see cref="Ok"/>, en çok 30, 14 ya da 7 günse o aşama, süre dolduysa <see cref="Expired"/>.
/// </summary>
public static class CertificateExpiryStages
{
    public const string Ok = "ok";

    public const string Days30 = "30";

    public const string Days14 = "14";

    public const string Days7 = "7";

    public const string Expired = "expired";

    /// <summary>Tüm aşamalar, kalan sürenin azalma sırasıyla.</summary>
    public static IReadOnlyList<string> All { get; } = [Ok, Days30, Days14, Days7, Expired];
}
