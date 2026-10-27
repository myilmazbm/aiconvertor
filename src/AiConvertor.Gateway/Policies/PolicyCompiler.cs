using System.Collections.ObjectModel;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Security;
using AiConvertor.Spi.Policies;

namespace AiConvertor.Gateway.Policies;

/// <summary>
/// Bir politika tipinin geçersiz kıldığı yanıt ve backend isteği kancaları (3M-3). Geçersiz kılınmayan kanca varsayılan
/// uygulamadır ve aşamada çağrılması gerekmez.
/// </summary>
[Flags]
internal enum PolicyResponseHooks
{
    None = 0,
    Response = 1,
    ErrorResponse = 2,
    BackendRequest = 4,
}

/// <summary>Bir proxy'nin seviye listeleri: proxy seviyesi ve endpoint sırasıyla her endpoint'in seviyesi.</summary>
internal readonly record struct ProxyPolicyLevels(
    IReadOnlyList<CompiledPolicy> Proxy, IReadOnlyList<IReadOnlyList<CompiledPolicy>> Endpoints);

/// <summary>
/// Snapshot politikalarının fabrika doğrulaması ve örneklerin kurulması (FR-4.1, FR-4.3). Kurallar docs/politikalar.md
/// "Derleme" bölümündedir. Doğrulama gezintisi Core'dadır (<see cref="SnapshotCheck"/>, K-020); kontrol düzlemi aynı
/// gezintiyi çağırır. Kurulum yalnız Gateway'dedir.
/// </summary>
internal static class PolicyCompiler
{
    // MR-11: mesaj sabittir. Fabrika istisnası çözülmüş config'teki bir secret'ı taşıyabilir; istisna nesnesi hiçbir
    // yere taşınmaz ve loglanmaz.
    private const string CreateFailedMessage = "The policy factory failed while creating the policy.";

    /// <summary>
    /// Her politika tanımını belge sırasıyla türünün fabrikasıyla doğrular ve hataları <paramref name="errors"/>'a
    /// ekler (<see cref="SnapshotCheck.ValidatePolicies"/>). Snapshot'ın değişkenleri çözülmüş ve Core doğrulamasından
    /// geçmiş olmalıdır.
    /// </summary>
    internal static void Validate(ConfigSnapshot snapshot, PolicyRegistry registry, List<ConfigError> errors)
    {
        ArgumentNullException.ThrowIfNull(registry);
        SnapshotCheck.ValidatePolicies(snapshot, registry.GetValidator, errors);
    }

    /// <summary>
    /// Her kullanım yeri için politika örneğini bir kez kurar; kullanılmayan global tanım kurulmaz. Seviye listesinin
    /// içi: önce <c>global_policies</c> başvuruları, sonra yerel <c>policies</c> (liste sırası). İlk kurulum hatasında
    /// o hatayla false döner. <see cref="Validate"/> hatasız geçmiş olmalıdır. Her <see cref="IPolicyFactory.Create"/>
    /// çağrısı <paramref name="truststores"/>'un DER kopyalarını <see cref="PolicyCreateContext.Truststores"/> olarak
    /// alır (SPI 1.3): kopya derleme başına bir kez kurulur ve bütün çağrılar aynı sözlüğü görür. Proxy'nin
    /// <c>proxy_key</c>'i <see cref="PolicyCreateContext.ProxyKey"/> olarak verilir (SPI 1.4, K-034 (g)): proxy başına bir
    /// kez eşlenir; proxy'nin, endpoint'lerinin ve proxy'nin andığı global politikaların kullanım yerleri aynı değeri alır.
    /// Snapshot'ın ortamı (<c>environment.name</c>, <see cref="Snapshots.CompiledSnapshot.EnvironmentName"/>'in değeri)
    /// her kullanım yerine <see cref="PolicyCreateContext.Environment"/> olarak verilir (SPI 1.5, K-031 (b) 6cM2-1 notu):
    /// kimlik politikaları ortamı derlendikleri snapshot'tan alır.
    /// </summary>
    internal static bool TryCreate(
        ConfigSnapshot snapshot,
        PolicyRegistry registry,
        IReadOnlyDictionary<string, CertificateBundle> truststores,
        [NotNullWhen(true)] out ProxyPolicyLevels[]? proxies,
        [NotNullWhen(false)] out ConfigError? error)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(truststores);

        var globals = new Dictionary<string, PolicyDefinition>(snapshot.Policies.Count, StringComparer.Ordinal);
        foreach (var definition in snapshot.Policies)
        {
            globals.Add(definition.Id, definition);
        }

        // Kodla kurulan snapshot'ta zorunlu ortam null olabilir; ortama dayanan fabrika boş ortamı reddeder.
        var creator = new Creator(registry, globals, CopyTruststores(truststores), snapshot.Environment?.Name);
        var result = new ProxyPolicyLevels[snapshot.Proxies.Count];
        proxies = null;
        for (var i = 0; i < result.Length; i++)
        {
            var proxy = snapshot.Proxies[i];
            var proxyPath = Item("$.proxies", i);
            var owner = new Owner(proxy.Id, ToPolicyProxyKey(proxy.ProxyKey));

            // Kurulum sırası belge sırasıdır: endpoint'ler, sonra proxy; ilk hata Validate'le aynı düzende bulunur.
            var endpoints = new IReadOnlyList<CompiledPolicy>[proxy.Endpoints.Count];
            for (var k = 0; k < endpoints.Length; k++)
            {
                var endpoint = proxy.Endpoints[k];
                if (!creator.TryCreateLevel(owner, PolicyLevel.Endpoint, endpoint.GlobalPolicies, endpoint.Policies,
                    Item(proxyPath + ".endpoints", k), out var endpointLevel, out error))
                {
                    return false;
                }

                endpoints[k] = endpointLevel;
            }

            if (!creator.TryCreateLevel(owner, PolicyLevel.Proxy, proxy.GlobalPolicies, proxy.Policies, proxyPath,
                out var proxyLevel, out error))
            {
                return false;
            }

            result[i] = new ProxyPolicyLevels(proxyLevel, endpoints);
        }

        proxies = result;
        error = null;
        return true;
    }

    /// <summary>
    /// Politikanın tipi <see cref="IPolicy.OnResponseAsync"/>, <see cref="IPolicy.OnErrorResponseAsync"/> ve
    /// <see cref="IPolicy.OnBackendRequestAsync"/>'i geçersiz kılıyor mu: arayüz eşlemesindeki hedef yöntemin bildiren tipi
    /// <see cref="IPolicy"/> değilse kılınmıştır. Zincir derlenirken bir kez hesaplanır (<see cref="PolicyChain.Create"/>);
    /// istek yolunda yansıma yoktur.
    /// </summary>
    internal static PolicyResponseHooks GetOverriddenResponseHooks(IPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        var map = policy.GetType().GetInterfaceMap(typeof(IPolicy));
        var hooks = PolicyResponseHooks.None;
        for (var i = 0; i < map.InterfaceMethods.Length; i++)
        {
            if (map.TargetMethods[i].DeclaringType == typeof(IPolicy))
            {
                continue;
            }

            var name = map.InterfaceMethods[i].Name;
            if (string.Equals(name, nameof(IPolicy.OnResponseAsync), StringComparison.Ordinal))
            {
                hooks |= PolicyResponseHooks.Response;
            }
            else if (string.Equals(name, nameof(IPolicy.OnErrorResponseAsync), StringComparison.Ordinal))
            {
                hooks |= PolicyResponseHooks.ErrorResponse;
            }
            else if (string.Equals(name, nameof(IPolicy.OnBackendRequestAsync), StringComparison.Ordinal))
            {
                hooks |= PolicyResponseHooks.BackendRequest;
            }
        }

        return hooks;
    }

    private static string Item(string listPath, int index) =>
        string.Create(CultureInfo.InvariantCulture, $"{listPath}[{index}]");

    // Core tipi SPI'ye geçmez (K-034 (g)): politikalar yalnız Spi'nin değer tipini görür.
    private static PolicyProxyKey? ToPolicyProxyKey(ProxyKeySettings? proxyKey) =>
        proxyKey is null ? null : new PolicyProxyKey { ClientId = proxyKey.ClientId, SecretHash = proxyKey.SecretHash };

    // Politikalar Core tipini görmez (SPI 1.3): ad → DER'ler, PEM sırasıyla. Paketin dizileri politikalara verilmez:
    // MemoryMarshal.TryGetArray yazılabilir diziyi verir ve hatalı bir eklenti paketi (CompiledSnapshot.Truststores) ve
    // upstream güvenini bozardı (6bG3-2). Kopya derleme başınadır; politika başına kopya belleği kullanım yeri sayısıyla
    // çarpardı. Eklentiler güvenilen koddur (K-010); kopya yalnız derlemenin ürün yapılarını korur.
    private static IReadOnlyDictionary<string, IReadOnlyList<ReadOnlyMemory<byte>>> CopyTruststores(
        IReadOnlyDictionary<string, CertificateBundle> truststores)
    {
        if (truststores.Count == 0)
        {
            return ReadOnlyDictionary<string, IReadOnlyList<ReadOnlyMemory<byte>>>.Empty;
        }

        var copies = new Dictionary<string, IReadOnlyList<ReadOnlyMemory<byte>>>(truststores.Count,
            StringComparer.Ordinal);
        foreach (var (name, bundle) in truststores)
        {
            var certificates = new ReadOnlyMemory<byte>[bundle.Count];
            for (var i = 0; i < certificates.Length; i++)
            {
                certificates[i] = bundle.Certificates[i].ToArray();
            }

            copies.Add(name, Array.AsReadOnly(certificates));
        }

        return new ReadOnlyDictionary<string, IReadOnlyList<ReadOnlyMemory<byte>>>(copies);
    }

    // Kullanım yerinin sahibi proxy: kimliği ve SPI'ye eşlenmiş anahtarı.
    private readonly record struct Owner(string ProxyId, PolicyProxyKey? ProxyKey);

    private sealed class Creator(
        PolicyRegistry registry,
        Dictionary<string, PolicyDefinition> globals,
        IReadOnlyDictionary<string, IReadOnlyList<ReadOnlyMemory<byte>>> truststores,
        string? environment)
    {
        public bool TryCreateLevel(
            Owner owner,
            PolicyLevel level,
            IReadOnlyList<string> globalPolicies,
            IReadOnlyList<PolicyDefinition> policies,
            string levelPath,
            out IReadOnlyList<CompiledPolicy> compiled,
            [NotNullWhen(false)] out ConfigError? error)
        {
            error = null;
            if (globalPolicies.Count + policies.Count == 0)
            {
                compiled = [];
                return true;
            }

            var result = new CompiledPolicy[globalPolicies.Count + policies.Count];
            compiled = result;
            for (var m = 0; m < globalPolicies.Count; m++)
            {
                // Başvurunun varlığını Core doğrulaması garanti eder.
                if (!globals.TryGetValue(globalPolicies[m], out var definition))
                {
                    throw new InvalidOperationException("A validated global policy reference could not be resolved.");
                }

                if (!TryCreate(definition, owner, level, Item(levelPath + ".global_policies", m), out var policy,
                    out error))
                {
                    return false;
                }

                result[m] = policy;
            }

            for (var j = 0; j < policies.Count; j++)
            {
                if (!TryCreate(policies[j], owner, level, Item(levelPath + ".policies", j), out var policy,
                    out error))
                {
                    return false;
                }

                result[globalPolicies.Count + j] = policy;
            }

            return true;
        }

        private bool TryCreate(
            PolicyDefinition definition,
            Owner owner,
            PolicyLevel level,
            string itemPath,
            [NotNullWhen(true)] out CompiledPolicy? compiled,
            [NotNullWhen(false)] out ConfigError? error)
        {
            // Türün kayıtlı olduğunu Validate garanti eder.
            if (!registry.TryGet(definition.Type, out var factory))
            {
                throw new InvalidOperationException("A validated policy type is not registered.");
            }

            var context = new PolicyCreateContext
            {
                PolicyId = definition.Id,
                ProxyId = owner.ProxyId,

                // Kalıcı biçim: M5 birleştirmesi ve kota kalıcılığı bu anahtarı kullanır. Sayaç deposu ortam başına
                // olduğu için ortam adı anahtara girmez.
                ScopeKey = string.Concat("p/", owner.ProxyId, "/", definition.Id),
                Truststores = truststores,
                ProxyKey = owner.ProxyKey,
                Environment = environment,
            };
            try
            {
                var policy = factory.Create(definition.Config, context);
                var category = factory.Category;
                if (policy is not null && PolicyCategoryOrder.IsKnown(category))
                {
                    compiled = new CompiledPolicy(policy, definition.Id, definition.Type, category, level,
                        factory.BodyAccess.HasFlag(PolicyBodyAccess.ReadRequestBody));
                    error = null;
                    return true;
                }
            }
            catch (Exception)
            {
                // OperationCanceledException dahil her istisna aynı sabit hataya çevrilir; istisna nesnesi taşınmaz.
            }

            compiled = null;
            error = new ConfigError(itemPath, ConfigErrorCodes.SnapshotCompileFailed, CreateFailedMessage);
            return false;
        }
    }
}
