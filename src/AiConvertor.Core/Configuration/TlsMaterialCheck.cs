using AiConvertor.Core.Security;

namespace AiConvertor.Core.Configuration;

/// <summary>
/// Doğrulama hattının TLS malzemesi aşaması (K-020, K-031): her keystore'un <c>private_key</c>'inin andığı değişkenin
/// değeri, zincirin yaprağıyla eşleşen şifresiz bir özel anahtar olmalıdır. Kontrol düzlemi ve Worker aynı aşamayı
/// <see cref="SnapshotCheck.TryValidate"/> içinde çalıştırır.
/// </summary>
internal static class TlsMaterialCheck
{
    // Sabit mesaj: anahtar, PEM ya da değişken adı hata yoluyla loga sızmaz.
    internal const string Message = "Private key is not valid for the certificate chain.";

    /// <summary>
    /// Çözülmüş ve snapshot doğrulamasından geçmiş snapshot'ın keystore'larını ordinal ad sırasıyla denetler; keystore
    /// başına en çok bir hata. Değişken yoksa <c>undefined_variable</c>, değer kurala uymuyorsa ya da yaprakla
    /// eşleşmiyorsa <c>invalid_certificate</c>. Yüklenen nesneler bırakılır; <c>PrepareForTls</c> çağrılmaz.
    /// </summary>
    public static IReadOnlyList<ConfigError> Validate(ConfigSnapshot resolved)
    {
        ArgumentNullException.ThrowIfNull(resolved);
        if (resolved.Environment.Tls is not { Keystores.Count: > 0 } tls)
        {
            return [];
        }

        var errors = new List<ConfigError>();
        foreach (var (name, keystore) in tls.Keystores)
        {
            var path = SecretReferences.PrivateKeyPath(name);

            // Şekil snapshot doğrulamasında denetlenmiştir; yine de bozuk başvuru kabul edilmez (fail-closed).
            if (!SecretReferences.TryParseReference(keystore.PrivateKey, out var variable))
            {
                errors.Add(new ConfigError(path, ConfigErrorCodes.InvalidCertificate, Message));
            }
            else if (!resolved.Variables.TryGetValue(variable, out var privateKeyPem))
            {
                errors.Add(new ConfigError(path, ConfigErrorCodes.UndefinedVariable, Message));
            }
            else if (!ServerCertificateMaterial.TryLoad(
                keystore.CertificateChain, privateKeyPem, out var leaf, out var intermediates))
            {
                errors.Add(new ConfigError(path, ConfigErrorCodes.InvalidCertificate, Message));
            }
            else
            {
                leaf.Dispose();
                foreach (var certificate in intermediates)
                {
                    certificate.Dispose();
                }
            }
        }

        return errors;
    }
}
