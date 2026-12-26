using System.Text;

namespace AiConvertor.Core.Configuration;

/// <summary>
/// Doğrulama hattının sticky imza anahtarı aşaması (K-020, K-042 (h)): çerez yazan her <c>sticky_session</c>'ın
/// <c>signing_key</c>'inin andığı değişken tanımlı ve en az <see cref="MinKeyBytes"/> UTF-8 baytı olmalıdır. Kontrol düzlemi
/// ve Worker aynı aşamayı <see cref="SnapshotCheck.TryValidate"/> içinde çalıştırır.
/// </summary>
internal static class StickySigningKeyCheck
{
    /// <summary>Anahtarın en küçük uzunluğu (UTF-8 bayt): HMAC-SHA256 çıktısının boyu.</summary>
    internal const int MinKeyBytes = 32;

    // Sabit mesaj: anahtar ya da değişken adı hata yoluyla loga sızmaz.
    internal const string Message =
        "Sticky session signing key must reference a defined variable of at least 32 UTF-8 bytes.";

    /// <summary>
    /// Çözülmüş ve snapshot doğrulamasından geçmiş snapshot'ın proxy'lerini sırayla denetler; proxy başına en çok bir hata.
    /// Değişken yoksa <c>undefined_variable</c>, değer kısaysa <c>invalid_value</c>.
    /// </summary>
    public static IReadOnlyList<ConfigError> Validate(ConfigSnapshot resolved)
    {
        ArgumentNullException.ThrowIfNull(resolved);
        var errors = new List<ConfigError>();
        for (var i = 0; i < resolved.Proxies.Count; i++)
        {
            // ip_hash anahtar kullanmaz.
            if (resolved.Proxies[i].Upstream.StickySession is not { Type: not StickySessionType.IpHash } sticky)
            {
                continue;
            }

            string code;
            if (SecretReferences.TryGetStickySigningKey(resolved, sticky, out var signingKey))
            {
                if (Encoding.UTF8.GetByteCount(signingKey) >= MinKeyBytes)
                {
                    continue;
                }

                code = ConfigErrorCodes.InvalidValue;
            }
            else
            {
                // Şekil snapshot doğrulamasında denetlenmiştir; yine de bozuk başvuru kabul edilmez (fail-closed).
                code = SecretReferences.TryParseReference(sticky.SigningKey, out _)
                    ? ConfigErrorCodes.UndefinedVariable
                    : ConfigErrorCodes.InvalidValue;
            }

            errors.Add(new ConfigError(
                SnapshotValidator.Item("$.proxies", i) + SecretReferences.StickySigningKeySuffix, code, Message));
        }

        return errors;
    }
}
