using AiConvertor.Core.Security;

namespace AiConvertor.Core.Configuration;

/// <summary>Ortamın TLS malzemesinin türü.</summary>
public enum TlsMaterialKind
{
    /// <summary>Keystore zinciri (<c>certificate_chain</c>; ilki yapraktır).</summary>
    Keystore,

    /// <summary>Truststore paketi.</summary>
    Truststore,
}

/// <summary>
/// Envanterin bir öğesi: malzemenin türü ve adı, sertifikaların DER'leri (PEM sırasıyla) ve en erken bitiş (UTC). Özel
/// anahtar ve PEM taşınmaz.
/// </summary>
/// <param name="Kind">Malzemenin türü.</param>
/// <param name="Name">Keystore ya da truststore adı.</param>
/// <param name="Certificates">Sertifikaların DER'leri, PEM sırasıyla; okuyan kod değiştirmez.</param>
/// <param name="EarliestNotAfter">Sertifikaların en erken bitişi, UTC (<see cref="CertificateExpiry.EarliestNotAfter"/>).</param>
public sealed record TlsInventoryItem(
    TlsMaterialKind Kind, string Name, IReadOnlyList<ReadOnlyMemory<byte>> Certificates, DateTimeOffset EarliestNotAfter);

/// <summary>
/// Ortamın TLS malzemesinin sertifika envanteri (K-031 (g)): kontrol düzleminin dağıtım denetimi ve süre uyarıları aynı
/// okumayı kullanır. Zincir ve paket sınırları snapshot doğrulamasınınkidir.
/// </summary>
public static class TlsInventory
{
    /// <summary>
    /// Önce keystore'lar, sonra truststore'lar; her grup ordinal ad sırasıyla (<see cref="TlsSettings"/>'in sözlükleri
    /// ordinal sıralıdır). Okunamayan zincir ya da paket listeye girmez; onu snapshot doğrulaması raporlar. Girdi yüzünden
    /// istisna fırlatılmaz; <paramref name="tls"/> null ise liste boştur.
    /// </summary>
    public static IReadOnlyList<TlsInventoryItem> Read(TlsSettings? tls)
    {
        if (tls is null)
        {
            return [];
        }

        var items = new List<TlsInventoryItem>(tls.Keystores.Count + tls.Truststores.Count);
        foreach (var (name, keystore) in tls.Keystores)
        {
            Add(items, TlsMaterialKind.Keystore, name, keystore.CertificateChain);
        }

        foreach (var (name, pem) in tls.Truststores)
        {
            Add(items, TlsMaterialKind.Truststore, name, pem);
        }

        return items;
    }

    /// <summary>
    /// Malzemenin sertifikalarının DER'leri, PEM sırasıyla; okunamazsa false. Ayrıştırma ve sınır tek yerdedir: keystore
    /// zinciri <see cref="ServerCertificateMaterial.MaxChainCertificates"/>, truststore paketi
    /// <see cref="CertificateBundle.MaxCertificates"/> sertifikadır. Politika doğrulamasının truststore sözlüğü
    /// (<see cref="SnapshotCheck.ReadTruststores"/>) da bunu kullanır. Girdi yüzünden istisna fırlatılmaz.
    /// </summary>
    internal static bool TryParse(TlsMaterialKind kind, string? pem, out IReadOnlyList<ReadOnlyMemory<byte>> certificates)
    {
        var maxCertificates = kind == TlsMaterialKind.Keystore
            ? ServerCertificateMaterial.MaxChainCertificates
            : CertificateBundle.MaxCertificates;
        if (pem is not null && CertificateBundle.TryParse(pem, maxCertificates, out var bundle))
        {
            certificates = bundle.Certificates;
            return true;
        }

        certificates = [];
        return false;
    }

    // Paketin DER'leri okunurken sertifika olarak doğrulanmıştır; en erken bitiş bu yüzden istisnasız hesaplanır.
    private static void Add(List<TlsInventoryItem> items, TlsMaterialKind kind, string name, string? pem)
    {
        if (TryParse(kind, pem, out var certificates))
        {
            items.Add(new TlsInventoryItem(kind, name, certificates, CertificateExpiry.EarliestNotAfter(certificates)));
        }
    }
}
