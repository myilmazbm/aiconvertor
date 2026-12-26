using System.Collections.ObjectModel;
using System.Diagnostics.CodeAnalysis;
using System.Text.Json;

namespace AiConvertor.Core.Configuration;

/// <summary>
/// Bir politika türünün config doğrulayıcısı: çözülmüş <paramref name="config"/>'i, onun JSON yolunu ve ortam girdisini
/// alır, hataları döndürür. Boş liste geçerli demektir. Gateway ve kontrol düzlemi bunu DI'daki fabrikanın bağlamlı
/// <c>Validate</c>'inden kurar ve girdiyi SPI bağlamına eşler (SPI 1.4, K-020, 6cM-3).
/// </summary>
/// <param name="config">Çözülmüş politika config'i.</param>
/// <param name="configPath"><paramref name="config"/>'in JSON yolu.</param>
/// <param name="inputs">
/// Ortam girdisi (<see cref="SnapshotCheck.ValidatePolicies"/> çağrı başına bir kez kurar). Salt okunurdur ve bir
/// doğrulama boyunca bütün doğrulayıcılarca paylaşılır.
/// </param>
public delegate IReadOnlyList<ConfigError>? PolicyConfigValidator(
    JsonElement config, string configPath, PolicyValidationInputs inputs);

/// <summary>
/// Worker'ın derlemeden önce uyguladığı doğrulama hattı (docs/politikalar.md "Derleme" 1–3. aşamalar,
/// docs/snapshot-bicimi.md "TLS malzemesi", K-020).
/// Gateway ve kontrol düzlemi aynı hattı çağırır; böylece kontrol düzleminin kabul ettiği snapshot'ı Worker reddetmez.
/// </summary>
public static class SnapshotCheck
{
    private const int MaxErrorsPerPolicy = 20;

    // MR-11: mesajlar sabittir. Doğrulayıcı istisnası çözülmüş config'teki bir secret'ı taşıyabilir; istisna nesnesi
    // hiçbir yere taşınmaz ve loglanmaz.
    private const string UnknownTypeMessage = "Policy type is not registered.";
    private const string ValidateFailedMessage = "The policy factory failed while validating the configuration.";

    /// <summary>
    /// Aşamaları sırayla çalıştırır: secret alanlarının şekli (çözülmemiş snapshot'ta,
    /// <see cref="SecretReferences.ValidateShapes"/>), <c>${VAR}</c> çözümü, snapshot doğrulaması, TLS malzemesi
    /// (özel anahtarın zincirle eşleşmesi), sticky imza anahtarı (varlık ve uzunluk) ve politika doğrulaması. İlk hatalı
    /// aşamanın hataları döner ve sonraki aşamalar çalışmaz; politika doğrulamasından önceki bir aşamada hata varsa hiçbir
    /// doğrulayıcı çağrılmaz.
    /// Başarıda <paramref name="errors"/> boştur ve <paramref name="resolved"/> çözülmüş snapshot'tır.
    /// </summary>
    /// <param name="policyValidators">Tür adından doğrulayıcıya; tür kayıtlı değilse null.</param>
    public static bool TryValidate(
        ConfigSnapshot snapshot,
        Func<string, PolicyConfigValidator?> policyValidators,
        [NotNullWhen(true)] out ConfigSnapshot? resolved,
        out IReadOnlyList<ConfigError> errors)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(policyValidators);
        resolved = null;

        // client_secret yerinde çözülür; çözümden sonra literal secret ile başvuru ayırt edilemez.
        errors = SecretReferences.ValidateShapes(snapshot);
        if (errors.Count > 0)
        {
            return false;
        }

        if (!VariableResolver.TryResolve(snapshot, out var candidate, out errors))
        {
            return false;
        }

        errors = SnapshotValidator.Validate(candidate);
        if (errors.Count > 0)
        {
            return false;
        }

        errors = TlsMaterialCheck.Validate(candidate);
        if (errors.Count > 0)
        {
            return false;
        }

        errors = StickySigningKeyCheck.Validate(candidate);
        if (errors.Count > 0)
        {
            return false;
        }

        var policyErrors = new List<ConfigError>();
        ValidatePolicies(candidate, policyValidators, policyErrors);
        errors = policyErrors;
        if (policyErrors.Count > 0)
        {
            return false;
        }

        resolved = candidate;
        return true;
    }

    /// <summary>
    /// Her politika tanımını belge sırasıyla türünün doğrulayıcısıyla doğrular ve hataları <paramref name="errors"/>'a
    /// ekler: kök politikalar (kullanılmayanlar dahil), sonra her proxy için endpoint politikaları ve proxy politikaları.
    /// Snapshot'ın değişkenleri çözülmüş ve snapshot doğrulamasından geçmiş olmalıdır. Doğrulayıcının istisnası ya da
    /// bozuk sonucu tek bir <c>snapshot_compile_failed</c> hatasına çevrilir ve gezinti sürer;
    /// <paramref name="policyValidators"/>'ın kendi istisnası çağırana taşınır. Ortam girdisi
    /// (<see cref="PolicyValidationInputs"/>; truststore sözlüğü <see cref="ReadTruststores"/>) çağrı başına bir kez kurulur
    /// ve bütün doğrulayıcılara aynı örnek verilir (6cM-3).
    /// </summary>
    public static void ValidatePolicies(
        ConfigSnapshot resolved, Func<string, PolicyConfigValidator?> policyValidators, List<ConfigError> errors)
    {
        ArgumentNullException.ThrowIfNull(resolved);
        ArgumentNullException.ThrowIfNull(policyValidators);
        ArgumentNullException.ThrowIfNull(errors);

        // Kodla kurulan snapshot'ta zorunlu ortam null olabilir; sözlük tls'siz ortamdaki gibi boştur.
        var inputs = new PolicyValidationInputs { Truststores = ReadTruststores(resolved.Environment?.Tls) };
        ValidateList(resolved.Policies, "$.policies", policyValidators, inputs, errors);
        for (var i = 0; i < resolved.Proxies.Count; i++)
        {
            var proxy = resolved.Proxies[i];
            var proxyPath = SnapshotValidator.Item("$.proxies", i);
            for (var k = 0; k < proxy.Endpoints.Count; k++)
            {
                ValidateList(proxy.Endpoints[k].Policies,
                    SnapshotValidator.Item(proxyPath + ".endpoints", k) + ".policies", policyValidators, inputs,
                    errors);
            }

            ValidateList(proxy.Policies, proxyPath + ".policies", policyValidators, inputs, errors);
        }
    }

    /// <summary>
    /// Politika doğrulamasının truststore sözlüğü (K-020, K-031 (d)): <c>environment.tls.truststores</c>'tan ad →
    /// sertifikaların DER'leri, PEM sırasıyla; adlar ordinal karşılaştırılır. Ayrıştırma ve paket sınırı envanterinkidir
    /// (<see cref="TlsInventory"/>; 6cM-4). Okunamayan paket sözlüğe girmez; onu snapshot doğrulaması raporlar.
    /// <paramref name="tls"/> null ya da truststore'suz ise sözlük boştur. DER dizileri bu çağrıya özgüdür: derlenmiş
    /// yapılarla paylaşılmaz, bu yüzden ayrı kopya kurulmaz.
    /// </summary>
    internal static IReadOnlyDictionary<string, IReadOnlyList<ReadOnlyMemory<byte>>> ReadTruststores(TlsSettings? tls)
    {
        if (tls is not { Truststores.Count: > 0 })
        {
            return ReadOnlyDictionary<string, IReadOnlyList<ReadOnlyMemory<byte>>>.Empty;
        }

        var truststores = new Dictionary<string, IReadOnlyList<ReadOnlyMemory<byte>>>(tls.Truststores.Count,
            StringComparer.Ordinal);
        foreach (var (name, pem) in tls.Truststores)
        {
            if (TlsInventory.TryParse(TlsMaterialKind.Truststore, pem, out var certificates))
            {
                truststores.Add(name, certificates);
            }
        }

        return new ReadOnlyDictionary<string, IReadOnlyList<ReadOnlyMemory<byte>>>(truststores);
    }

    private static void ValidateList(
        IReadOnlyList<PolicyDefinition> policies,
        string listPath,
        Func<string, PolicyConfigValidator?> policyValidators,
        PolicyValidationInputs inputs,
        List<ConfigError> errors)
    {
        for (var j = 0; j < policies.Count; j++)
        {
            var policy = policies[j];
            var itemPath = SnapshotValidator.Item(listPath, j);

            // Çözücünün istisnası bir programlama hatasıdır; yakalanmaz.
            var validator = policyValidators(policy.Type);
            if (validator is null)
            {
                errors.Add(new ConfigError(itemPath + ".type", ConfigErrorCodes.UnknownPolicyType, UnknownTypeMessage));
                continue;
            }

            var configPath = itemPath + ".config";
            var start = errors.Count;
            if (!TryCollect(validator, policy.Config, configPath, inputs, errors))
            {
                // Yarım eklenen hatalar atılır: bozuk sonuçtan tek hata kalır.
                errors.RemoveRange(start, errors.Count - start);
                errors.Add(new ConfigError(itemPath, ConfigErrorCodes.SnapshotCompileFailed, ValidateFailedMessage));
            }
        }
    }

    // Sonuç listesi de eklenti kodudur (tembel liste fırlatabilir); gezintisi de try içindedir. Null liste, null öğe
    // ya da kodu veya mesajı null olan öğe doğrulayıcı hatasıdır.
    private static bool TryCollect(
        PolicyConfigValidator validator,
        JsonElement config,
        string configPath,
        PolicyValidationInputs inputs,
        List<ConfigError> errors)
    {
        try
        {
            var results = validator(config, configPath, inputs);
            if (results is null)
            {
                return false;
            }

            var count = results.Count;
            for (var n = 0; n < count; n++)
            {
                var result = results[n];
                if (result is null || result.Code is null || result.Message is null)
                {
                    return false;
                }

                if (n < MaxErrorsPerPolicy)
                {
                    errors.Add(IsWithin(result.Path, configPath) ? result : result with { Path = configPath });
                }
            }

            return true;
        }
        catch (Exception)
        {
            // OperationCanceledException dahil her istisna aynı sabit hataya çevrilir; istisna nesnesi taşınmaz.
            return false;
        }
    }

    // Hata, config'in kendisinde ya da altında olmalıdır: başka bir alana işaret eden yol kullanıcıyı yanıltırdı.
    private static bool IsWithin(string? path, string configPath) =>
        path is not null
        && path.StartsWith(configPath, StringComparison.Ordinal)
        && (path.Length == configPath.Length || path[configPath.Length] is '.' or '[');
}
