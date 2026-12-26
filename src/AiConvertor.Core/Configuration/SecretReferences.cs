using System.Diagnostics.CodeAnalysis;
using System.Text.Json;

namespace AiConvertor.Core.Configuration;

/// <summary>
/// Secret taşıyan alanların <c>${AD}</c> başvuruları (K-031 (b), (c), K-042 (h)): keystore <c>private_key</c>'leri, politika
/// config'lerinin üst düzey <c>client_secret</c> alanı ve <c>sticky_session.signing_key</c>. Kurallar
/// docs/snapshot-bicimi.md "Değişkenler"dedir.
/// </summary>
public static class SecretReferences
{
    /// <summary>Politika config'inin ayrılmış secret alanının adı.</summary>
    internal const string ClientSecretField = "client_secret";

    /// <summary>İmza anahtarının, proxy'nin yoluna göre yolu.</summary>
    internal const string StickySigningKeySuffix = ".upstream.sticky_session.signing_key";

    private const string KeystoresPath = "$.environment.tls.keystores";
    private const string ClientSecretMessage = "client_secret must be a single ${NAME} variable reference.";

    /// <summary>
    /// Çözülmemiş snapshot'ta politika config'lerinin üst düzey <c>client_secret</c> alanlarının şeklini denetler: alan
    /// varsa tam olarak <c>${AD}</c> biçiminde bir dize olmalıdır (<c>invalid_value</c>). Değer yerinde çözüldüğü için
    /// denetim çözümden önce yapılır. Hatalar belge sırasıyladır: kök politikalar, sonra her proxy için endpoint
    /// politikaları ve proxy politikaları.
    /// </summary>
    public static IReadOnlyList<ConfigError> ValidateShapes(ConfigSnapshot unresolved)
    {
        ArgumentNullException.ThrowIfNull(unresolved);
        var errors = new List<ConfigError>();
        VisitPolicies(unresolved, (config, configPath) =>
        {
            if (config.ValueKind == JsonValueKind.Object
                && config.TryGetProperty(ClientSecretField, out var value)
                && !(value.ValueKind == JsonValueKind.String && TryParseReference(value.GetString(), out _)))
            {
                errors.Add(new ConfigError(configPath + "." + ClientSecretField, ConfigErrorCodes.InvalidValue,
                    ClientSecretMessage));
            }
        });
        return errors;
    }

    /// <summary>
    /// Şekli geçerli secret başvuruları, belge sırasıyla: keystore <c>private_key</c>'leri (ordinal ad sırasıyla), kök
    /// politikaların <c>client_secret</c>'ları, sonra her proxy için endpoint politikalarının <c>client_secret</c>'ları,
    /// <c>sticky_session.signing_key</c> ve proxy politikalarının <c>client_secret</c>'ları. Şekli bozuk alan atlanır; onu
    /// doğrulama raporlar. Kontrol düzleminin <c>secret_required</c> denetimi bunu çözülmemiş snapshot'ta kullanır.
    /// </summary>
    public static IReadOnlyList<SecretReference> Collect(ConfigSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var references = new List<SecretReference>();
        if (snapshot.Environment.Tls is { } tls)
        {
            foreach (var (name, keystore) in tls.Keystores)
            {
                if (TryParseReference(keystore.PrivateKey, out var variable))
                {
                    references.Add(new SecretReference(PrivateKeyPath(name), variable));
                }
            }
        }

        VisitPolicies(snapshot, (config, configPath) =>
        {
            if (config.ValueKind == JsonValueKind.Object
                && config.TryGetProperty(ClientSecretField, out var value)
                && value.ValueKind == JsonValueKind.String
                && TryParseReference(value.GetString(), out var variable))
            {
                references.Add(new SecretReference(configPath + "." + ClientSecretField, variable));
            }
        }, (proxy, proxyPath) =>
        {
            if (TryParseReference(proxy.Upstream.StickySession?.SigningKey, out var variable))
            {
                references.Add(new SecretReference(proxyPath + StickySigningKeySuffix, variable));
            }
        });
        return references;
    }

    /// <summary>
    /// Çözülmüş snapshot'tan keystore'un özel anahtar PEM'ini verir (K-031 (b)): keystore varsa, <c>private_key</c>'i tek
    /// bir <c>${AD}</c> başvurusuysa ve AD <see cref="ConfigSnapshot.Variables"/>'ta tanımlıysa true. Alan yerinde
    /// çözülmediği için değer değişkenden okunur. Gateway'in sunucu bağlamı ve upstream istemci sertifikası aynı kuralı
    /// kullanır.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="resolved"/> ya da <paramref name="keystoreName"/> null.</exception>
    public static bool TryGetPrivateKeyPem(
        ConfigSnapshot resolved, string keystoreName, [NotNullWhen(true)] out string? pem)
    {
        ArgumentNullException.ThrowIfNull(resolved);
        ArgumentNullException.ThrowIfNull(keystoreName);
        pem = null;
        return resolved.Environment.Tls is { } tls
            && tls.Keystores.TryGetValue(keystoreName, out var keystore)
            && TryParseReference(keystore.PrivateKey, out var variable)
            && resolved.Variables.TryGetValue(variable, out pem);
    }

    /// <summary>
    /// Çözülmüş snapshot'tan sticky çerezinin imza anahtarını verir (K-042 (h)): <c>signing_key</c> tek bir <c>${AD}</c>
    /// başvurusuysa ve AD <see cref="ConfigSnapshot.Variables"/>'ta tanımlıysa true. Alan yerinde çözülmediği için değer
    /// değişkenden okunur. Uzunluğu denetlemez; onu <see cref="SnapshotCheck"/> denetler.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="resolved"/> ya da <paramref name="settings"/> null.</exception>
    public static bool TryGetStickySigningKey(
        ConfigSnapshot resolved, StickySessionSettings settings, [NotNullWhen(true)] out string? signingKey)
    {
        ArgumentNullException.ThrowIfNull(resolved);
        ArgumentNullException.ThrowIfNull(settings);
        signingKey = null;
        return TryParseReference(settings.SigningKey, out var variable)
            && resolved.Variables.TryGetValue(variable, out signingKey);
    }

    /// <summary>
    /// Değer tam olarak <c>${AD}</c> ise ve AD değişken adı kuralına uyuyorsa true; <c>$${</c> kaçışı, ek metin ya da
    /// birden çok başvuru false verir.
    /// </summary>
    internal static bool TryParseReference(string? value, [NotNullWhen(true)] out string? variableName)
    {
        variableName = null;
        if (value is not { Length: > 3 }
            || !value.StartsWith("${", StringComparison.Ordinal)
            || value[^1] != '}')
        {
            return false;
        }

        // Ad kuralı '$', '{' ve '}' karakterlerini dışlar; "${A}${B}" gibi birden çok başvuru burada reddedilir.
        var name = value[2..^1];
        if (!ConfigNames.IsVariableName(name))
        {
            return false;
        }

        variableName = name;
        return true;
    }

    /// <summary>
    /// Keystore'un <c>private_key</c> yolu. Ad kuralına uymayan ad yola girmez (yol segmenti kuralı); yol sözlüğün
    /// kendisidir.
    /// </summary>
    internal static string PrivateKeyPath(string keystoreName) =>
        ConfigNames.IsIdentifier(keystoreName) ? KeystoresPath + "." + keystoreName + ".private_key" : KeystoresPath;

    // VariableResolver ve SnapshotCheck.ValidatePolicies ile aynı belge sırası. visitUpstream, upstream'in yerinde çağrılır:
    // endpoint politikalarından sonra, proxy politikalarından önce.
    private static void VisitPolicies(
        ConfigSnapshot snapshot, Action<JsonElement, string> visit, Action<ApiProxy, string>? visitUpstream = null)
    {
        VisitList(snapshot.Policies, "$.policies", visit);
        for (var i = 0; i < snapshot.Proxies.Count; i++)
        {
            var proxy = snapshot.Proxies[i];
            var proxyPath = SnapshotValidator.Item("$.proxies", i);
            for (var k = 0; k < proxy.Endpoints.Count; k++)
            {
                VisitList(proxy.Endpoints[k].Policies,
                    SnapshotValidator.Item(proxyPath + ".endpoints", k) + ".policies", visit);
            }

            visitUpstream?.Invoke(proxy, proxyPath);
            VisitList(proxy.Policies, proxyPath + ".policies", visit);
        }
    }

    private static void VisitList(
        IReadOnlyList<PolicyDefinition> policies, string listPath, Action<JsonElement, string> visit)
    {
        for (var j = 0; j < policies.Count; j++)
        {
            visit(policies[j].Config, SnapshotValidator.Item(listPath, j) + ".config");
        }
    }
}

/// <summary>Bir secret başvurusu: alanın JSON yolu ve andığı değişkenin adı.</summary>
/// <param name="Path">Alanın JSON yolu (ör. <c>$.environment.tls.keystores.main.private_key</c>).</param>
/// <param name="VariableName">Başvurulan değişkenin adı (<c>${AD}</c>'deki AD).</param>
public readonly record struct SecretReference(string Path, string VariableName);
