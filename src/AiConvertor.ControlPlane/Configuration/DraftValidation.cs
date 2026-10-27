using System.Globalization;
using AiConvertor.Api.Contracts.Problems;
using AiConvertor.Core.Configuration;

namespace AiConvertor.ControlPlane.Configuration;

/// <summary>
/// Kayıt anı doğrulaması: snapshot parçası, taslak bir snapshot'a (probe) yerleştirilir ve Core
/// <see cref="SnapshotValidator"/> ile denetlenir. Böylece kurallar tek yerdedir. Sonuçta yalnız parçanın önekine ait
/// hatalar kalır ve yolları parçanın köküne çevrilir (<c>$.environment.name</c> → <c>$.name</c>,
/// <c>$.policies[1].id</c> → <c>$[1].id</c>, <c>$.proxies[0].base_path</c> → <c>$.base_path</c>). Değişken çözümüne
/// bağlı kurallar dağıtımda denetlenir.
/// </summary>
internal static class DraftValidation
{
    internal const string EnvironmentPrefix = "$.environment";
    internal const string ErrorTemplatesPrefix = "$.error_templates";
    internal const string PoliciesPrefix = "$.policies";
    internal const string ProxyPrefix = "$.proxies[0]";

    private const string Root = "$";
    private const string VariableStart = "${";

    /// <summary>Denetlenmeyen parçanın yerini tutan geçerli ortam; hataları sonuca girmez.</summary>
    internal static EnvironmentDefinition NeutralEnvironment { get; } = new()
    {
        Name = "draft",
        Type = EnvironmentType.Test,
        ProtocolFamily = ProtocolFamily.Http,
    };

    /// <summary>Ortam tanımını denetler; yollar tanımın köküne görelidir.</summary>
    public static IReadOnlyList<ProblemError> ValidateEnvironment(EnvironmentDefinition environment)
    {
        ArgumentNullException.ThrowIfNull(environment);
        return Select(SnapshotValidator.Validate(Probe(environment)), EnvironmentPrefix);
    }

    /// <summary>Sistem geneli hata şablonu sözlüğünü denetler; yollar sözlüğün köküne görelidir.</summary>
    public static IReadOnlyList<ProblemError> ValidateErrorTemplates(IReadOnlyDictionary<string, ErrorTemplate> templates)
    {
        ArgumentNullException.ThrowIfNull(templates);
        return Select(SnapshotValidator.Validate(Probe(NeutralEnvironment) with { ErrorTemplates = templates }),
            ErrorTemplatesPrefix);
    }

    /// <summary>
    /// Global politika listesini denetler: kimlik ve tür biçimi, config'in nesne olması, kimlik tekilliği, 256 sınırı ve
    /// <c>client_secret</c> şekli (<see cref="SecretReferences.ValidateShapes"/>). Politika türünün config doğrulaması
    /// değişken çözümüne bağlı olduğu için dağıtımdadır; truststore başvurusu da ortamın truststore'larına bağlı olduğu için
    /// dağıtımda denetlenir (<c>unknown_truststore</c> atlanır).
    /// </summary>
    public static IReadOnlyList<ProblemError> ValidateGlobalPolicies(IReadOnlyList<PolicyDefinition> policies)
    {
        ArgumentNullException.ThrowIfNull(policies);
        return SelectDeferred(Probe(NeutralEnvironment) with { Policies = policies }, PoliciesPrefix);
    }

    /// <summary>
    /// Proxy taslağını nötr ortamda ve mevcut global politikalarla denetler; yollar taslağın köküne görelidir. Global
    /// politika listesinin kendi hataları sonuca girmez. <c>client_secret</c> şekli de denetlenir. Ortama bağlı iki kural
    /// dağıtıma ertelenir: URL'si <c>${</c> içeren hedefin <c>invalid_url</c> hatası (değişken ortamda çözülür) ve
    /// <c>unknown_truststore</c> (ortamın truststore'ları dağıtımda bilinir).
    /// </summary>
    public static IReadOnlyList<ProblemError> ValidateProxy(ApiProxy proxy, IReadOnlyList<PolicyDefinition> globalPolicies)
    {
        ArgumentNullException.ThrowIfNull(proxy);
        ArgumentNullException.ThrowIfNull(globalPolicies);
        var errors = SelectDeferred(Probe(NeutralEnvironment) with { Policies = globalPolicies, Proxies = [proxy] },
            ProxyPrefix);

        var targets = proxy.Upstream.Targets;
        HashSet<string>? deferred = null;
        for (var k = 0; k < targets.Count; k++)
        {
            if (targets[k].Url.Contains(VariableStart, StringComparison.Ordinal))
            {
                (deferred ??= new HashSet<string>(StringComparer.Ordinal)).Add(
                    string.Create(CultureInfo.InvariantCulture, $"$.upstream.targets[{k}].url"));
            }
        }

        return deferred is null
            ? errors
            : errors.Where(e => !(string.Equals(e.Code, ConfigErrorCodes.InvalidUrl, StringComparison.Ordinal)
                && deferred.Contains(e.Path))).ToList();
    }

    /// <summary>Önekin hatalarını, yolları parçanın köküne çevrilmiş olarak ve belge sırasıyla döndürür.</summary>
    internal static IReadOnlyList<ProblemError> Select(IReadOnlyList<ConfigError> errors, string prefix)
    {
        var selected = new List<ProblemError>();
        foreach (var error in errors)
        {
            if (Rebase(error.Path, prefix) is { } path)
            {
                selected.Add(new ProblemError { Path = path, Code = error.Code, Message = error.Message });
            }
        }

        return selected;
    }

    /// <summary>
    /// Yol öneke aitse parçanın köküne çevrilmiş yolu, değilse null döndürür. Önek ancak bütün bir segmentse eşleşir:
    /// <c>$.environmentx</c> <c>$.environment</c>'a ait değildir.
    /// </summary>
    internal static string? Rebase(string path, string prefix)
    {
        if (!path.StartsWith(prefix, StringComparison.Ordinal))
        {
            return null;
        }

        if (path.Length == prefix.Length)
        {
            return Root;
        }

        return path[prefix.Length] is '.' or '[' ? string.Concat(Root, path.AsSpan(prefix.Length)) : null;
    }

    // Proxy ve global politika kaydının ortak adımı: snapshot doğrulaması (unknown_truststore hariç; kural dağıtımda
    // denetlenir) ve secret alanlarının şekli. Ortam kaydı bunu kullanmaz; orada truststore kuralı aynen kalır.
    private static List<ProblemError> SelectDeferred(ConfigSnapshot probe, string prefix)
    {
        var errors = new List<ProblemError>();
        foreach (var error in Select(SnapshotValidator.Validate(probe), prefix))
        {
            if (!string.Equals(error.Code, ConfigErrorCodes.UnknownTruststore, StringComparison.Ordinal))
            {
                errors.Add(error);
            }
        }

        errors.AddRange(Select(SecretReferences.ValidateShapes(probe), prefix));
        return errors;
    }

    private static ConfigSnapshot Probe(EnvironmentDefinition environment) => new()
    {
        SchemaVersion = SnapshotSerializer.CurrentSchemaVersion,
        Revision = 1,
        Environment = environment,
        Proxies = [],
    };
}
