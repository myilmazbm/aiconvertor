using System.Collections.Frozen;
using System.Collections.ObjectModel;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using AiConvertor.Core.Security;

namespace AiConvertor.Core.Configuration;

// Ortamın TLS malzemesi ve ona başvuruların kuralları (K-031); tablo docs/snapshot-bicimi.md "Kural → kod → Path".
// Buradaki kurallar şekil ve algoritma kurallarıdır, çözülmemiş ve çözülmüş snapshot'ta aynı sonucu verir. Özel anahtarın
// zincirle eşleşmesi değişken değerine bağlıdır ve TlsMaterialCheck'tedir. Zamana bağlı kural (süre dolumu) yoktur:
// Worker yeniden başlarken eski revizyonu reddetmemelidir.
public static partial class SnapshotValidator
{
    private const int MaxTlsEntryCount = 16;
    private const string TlsPath = "$.environment.tls";
    private const string TruststoreField = "truststore";

    // Mesajlar sabittir: PEM, anahtar ya da değişken değeri hata yoluyla loga sızmaz.
    private const string ChainMessage =
        "Certificate chain must be 1-8 PEM certificates without weak signature or key algorithms.";
    private const string UnknownTruststoreMessage =
        "Truststore must name a truststore defined in environment.tls.truststores.";
    private const string RootlessTruststoreMessage = "Policy truststore must contain a self-signed root certificate.";

    private static readonly IReadOnlySet<string> NoNames = FrozenSet<string>.Empty;

    private static readonly TlsNames NoTls = new(
        new TruststoreNames(ReadOnlyDictionary<string, string>.Empty, NoNames),
        new KeystoreNames(ReadOnlyDictionary<string, KeystoreSettings>.Empty, NoNames));

    // Dönen değer proxy ve politika başvurularının kurallarının girdisidir; tls yoksa boş. Varlık denetimi tüm tanımlara
    // bakar: sayı ya da ad hatalı sözlük, başvurularda ikinci hata üretmez. Kök ve EKU kuralları yalnız değeri denetlenip
    // geçerli bulunan girdilere bakar.
    private static TlsNames ValidateTls(TlsSettings? tls, List<ConfigError> errors)
    {
        if (tls is null)
        {
            return NoTls;
        }

        var serverAuth = ValidateKeystores(tls.Keystores, tls.ServerCertificate, out var withoutClientAuth, errors);
        var rootless = ValidateTruststores(tls.Truststores, errors);
        if (tls.ServerCertificate is { } name)
        {
            const string ServerPath = TlsPath + ".server_certificate";
            if (!tls.Keystores.ContainsKey(name))
            {
                Add(errors, ServerPath, ConfigErrorCodes.UnknownKeystore,
                    "Server certificate must name a keystore defined in environment.tls.keystores.");
            }
            else if (serverAuth == false)
            {
                Add(errors, ServerPath, ConfigErrorCodes.InvalidCertificate,
                    "The server certificate's extended key usage must include server authentication.");
            }
        }

        return new TlsNames(new(tls.Truststores, rootless), new(tls.Keystores, withoutClientAuth));
    }

    // Dönen değer server_certificate'in andığı keystore'un yaprağı serverAuth'a izin veriyorsa true, vermiyorsa false;
    // keystore yoksa ya da zinciri hatalıysa (hatası raporlanmıştır) null. withoutClientAuth, zinciri geçerli olup yaprağı
    // clientAuth'a izin vermeyen keystore'ların adlarıdır (client_certificate'in EKU kuralı, K-041).
    private static bool? ValidateKeystores(
        IReadOnlyDictionary<string, KeystoreSettings> keystores, string? serverCertificate,
        out IReadOnlySet<string> withoutClientAuth, List<ConfigError> errors)
    {
        const string Path = TlsPath + ".keystores";
        withoutClientAuth = NoNames;
        if (keystores.Count > MaxTlsEntryCount)
        {
            Add(errors, Path, ConfigErrorCodes.OutOfRange, "Keystores must have at most 16 entries.");
            return null;
        }

        // Hatalı ad sayısından bağımsız tek hata; hatalı ad yola ve mesaja girmez, girdinin içi denetlenmez.
        if (keystores.Keys.Any(key => !IsIdentifier(key)))
        {
            Add(errors, Path, ConfigErrorCodes.InvalidValue, "Keystore names must be 1-64 characters of a-z, 0-9 or '-'.");
        }

        bool? serverAuth = null;
        HashSet<string>? serverOnly = null;
        foreach (var (name, keystore) in keystores)
        {
            if (!IsIdentifier(name))
            {
                continue;
            }

            var itemPath = Path + "." + name;
            if (!IsValidChain(keystore.CertificateChain, out var allowsServerAuth, out var allowsClientAuth))
            {
                Add(errors, itemPath + ".certificate_chain", ConfigErrorCodes.InvalidCertificate, ChainMessage);
            }
            else
            {
                if (string.Equals(name, serverCertificate, StringComparison.Ordinal))
                {
                    serverAuth = allowsServerAuth;
                }

                if (!allowsClientAuth)
                {
                    (serverOnly ??= new HashSet<string>(StringComparer.Ordinal)).Add(name);
                }
            }

            if (!SecretReferences.TryParseReference(keystore.PrivateKey, out _))
            {
                Add(errors, itemPath + ".private_key", ConfigErrorCodes.InvalidValue,
                    "private_key must be a single ${NAME} variable reference.");
            }
        }

        withoutClientAuth = serverOnly ?? NoNames;
        return serverAuth;
    }

    // Dönen küme, değeri geçerli olup kendinden imzalı sertifika taşımayan truststore'ların adlarıdır (politika kök kuralı).
    // Kök bilgisi değer ayrıştırılırken hesaplanır; paket ikinci kez açılmaz. Değeri denetlenmeyen (sayı sınırı aşıldı, ad
    // hatalı) ya da geçersiz truststore kümede yoktur: o hata raporlanmıştır, başvuruda ikinci hata üretilmez.
    private static IReadOnlySet<string> ValidateTruststores(
        IReadOnlyDictionary<string, string> truststores, List<ConfigError> errors)
    {
        const string Path = TlsPath + ".truststores";
        if (truststores.Count > MaxTlsEntryCount)
        {
            Add(errors, Path, ConfigErrorCodes.OutOfRange, "Truststores must have at most 16 entries.");
            return NoNames;
        }

        if (truststores.Keys.Any(key => !IsIdentifier(key)))
        {
            Add(errors, Path, ConfigErrorCodes.InvalidValue,
                "Truststore names must be 1-64 characters of a-z, 0-9 or '-'.");
        }

        HashSet<string>? rootless = null;
        foreach (var (name, pem) in truststores)
        {
            if (!IsIdentifier(name))
            {
                continue;
            }

            if (!IsValidTruststore(pem, out var hasRoot))
            {
                Add(errors, Path + "." + name, ConfigErrorCodes.InvalidCertificate,
                    "Truststore must be 1-32 PEM certificates without weak signature or key algorithms.");
            }
            else if (!hasRoot)
            {
                (rootless ??= new HashSet<string>(StringComparer.Ordinal)).Add(name);
            }
        }

        return rootless ?? NoNames;
    }

    // connection içinde http_version'dan sonra denetlenir. Hedef sayısı ya da bir URL hatalıysa o alan raporlanmıştır;
    // şema kuralı ikinci bir hata üretmez.
    private static void ValidateUpstreamTruststore(
        Upstream upstream, string path, IReadOnlyDictionary<string, string> truststores, List<ConfigError> errors)
    {
        if (upstream.Connection?.Truststore is not { } name)
        {
            return;
        }

        var truststorePath = path + ".connection.truststore";
        if (!truststores.ContainsKey(name))
        {
            Add(errors, truststorePath, ConfigErrorCodes.UnknownTruststore, UnknownTruststoreMessage);
        }
        else if (AllTargetsAreHttps(upstream.Targets) == false)
        {
            Add(errors, truststorePath, ConfigErrorCodes.InvalidValue, "truststore requires https targets.");
        }
    }

    // Politika config'inin ayrılmış truststore alanı (K-031 (c)); dize olmayan değeri türün fabrikası doğrular. Önce varlık,
    // sonra kök. Politikada truststore verilirse güven yalnız pakettir (K-031 (d) notu): köksüz paket mtls'de istemciyi
    // doğrulayamaz, jwt ve introspection'da sistem köklerine düşerdi. Kural her türe uygulanır; kontrol düzlemi dağıtımda,
    // Worker derlemede aynı sonucu verir (K-020).
    private static void ValidatePolicyTruststore(
        JsonElement config, string configPath, TruststoreNames truststores, List<ConfigError> errors)
    {
        if (!config.TryGetProperty(TruststoreField, out var value) || value.ValueKind != JsonValueKind.String)
        {
            return;
        }

        var name = value.GetString()!;
        if (!truststores.Defined.ContainsKey(name))
        {
            Add(errors, configPath + "." + TruststoreField, ConfigErrorCodes.UnknownTruststore, UnknownTruststoreMessage);
        }
        else if (truststores.Rootless.Contains(name))
        {
            Add(errors, configPath + "." + TruststoreField, ConfigErrorCodes.InvalidValue, RootlessTruststoreMessage);
        }
    }

    // Zincir 1–8 sertifikadır, ilki yapraktır ve hiçbiri zayıf değildir. EKU bilgisi yalnız zincir geçerliyse anlamlıdır
    // (CertificateUsages).
    private static bool IsValidChain(string pem, out bool allowsServerAuth, out bool allowsClientAuth)
    {
        allowsServerAuth = false;
        allowsClientAuth = false;
        if (!CertificateBundle.TryParse(pem, ServerCertificateMaterial.MaxChainCertificates, out var bundle))
        {
            return false;
        }

        var certificates = bundle.CreateCollection();
        try
        {
            var leaf = certificates[0];
            if (CertificatePolicy.UsesWeakAlgorithm(leaf, certificates.Skip(1)))
            {
                return false;
            }

            allowsServerAuth = CertificateUsages.AllowsServerAuth(leaf);
            allowsClientAuth = CertificateUsages.AllowsClientAuth(leaf);
            return true;
        }
        finally
        {
            Dispose(certificates);
        }
    }

    // hasRoot: paket en az bir kendinden imzalı sertifika taşır (CertificateBundle.CreateTrust'ın güven çapası ayrımı);
    // yalnız paket geçerliyse anlamlıdır.
    private static bool IsValidTruststore(string pem, out bool hasRoot)
    {
        hasRoot = false;
        if (!CertificateBundle.TryParse(pem, CertificateBundle.MaxCertificates, out var bundle))
        {
            return false;
        }

        var certificates = bundle.CreateCollection();
        try
        {
            if (certificates.Any(CertificatePolicy.IsWeak))
            {
                return false;
            }

            hasRoot = certificates.Any(CertificatePolicy.IsSelfSigned);
            return true;
        }
        finally
        {
            Dispose(certificates);
        }
    }

    private static void Dispose(X509Certificate2Collection certificates)
    {
        foreach (var certificate in certificates)
        {
            certificate.Dispose();
        }
    }

    // Politika başvurularının gördüğü truststore bilgisi: Defined varlık kuralının, Rootless kök kuralının girdisidir.
    private readonly record struct TruststoreNames(IReadOnlyDictionary<string, string> Defined, IReadOnlySet<string> Rootless);

    // client_certificate'in gördüğü keystore bilgisi: Defined varlık kuralının, WithoutClientAuth EKU kuralının girdisidir.
    private readonly record struct KeystoreNames(
        IReadOnlyDictionary<string, KeystoreSettings> Defined, IReadOnlySet<string> WithoutClientAuth);

    private readonly record struct TlsNames(TruststoreNames Truststores, KeystoreNames Keystores);
}
