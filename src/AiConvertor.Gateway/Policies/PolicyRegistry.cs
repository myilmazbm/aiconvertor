using System.Diagnostics.CodeAnalysis;
using AiConvertor.Core.Configuration;
using AiConvertor.Gateway.Hosting;
using AiConvertor.Spi.Policies;

namespace AiConvertor.Gateway.Policies;

/// <summary>
/// DI'da kayıtlı politika fabrikalarının tür kaydı (FR-4.1, MR-10, K-010). Kayıt başlangıçta bir kez kurulur;
/// hatalı kayıt süreci başlatmaz (fail-closed).
/// </summary>
internal sealed class PolicyRegistry
{
    private readonly Dictionary<string, IPolicyFactory> _factories = new(StringComparer.Ordinal);
    private readonly Dictionary<string, PolicyConfigValidator> _validators = new(StringComparer.Ordinal);

    /// <exception cref="GatewayConfigurationException">
    /// Null fabrika, biçimi geçersiz ya da yinelenen tür, sıra tablosunda olmayan kategori.
    /// </exception>
    public PolicyRegistry(IEnumerable<IPolicyFactory> factories)
    {
        ArgumentNullException.ThrowIfNull(factories);
        foreach (var factory in factories)
        {
            if (factory is null)
            {
                throw new GatewayConfigurationException("A registered policy factory is null.");
            }

            // Tür adı, snapshot'taki politika türüyle aynı kimlik kuralına uyar (ConfigNames). Geçersiz tür adı denetim
            // karakteri taşıyabilir; mesaja fabrikanın CLR tip adı yazılır.
            var type = factory.Type;
            if (!ConfigNames.IsIdentifier(type))
            {
                throw new GatewayConfigurationException(
                    $"Policy factory {factory.GetType().FullName} must declare a type of 1-64 characters of a-z, 0-9 " +
                    "or '-'.");
            }

            if (!PolicyCategoryOrder.IsKnown(factory.Category))
            {
                throw new GatewayConfigurationException(
                    $"Policy type '{type}' declares a category that is not in the policy order table.");
            }

            if (!_factories.TryAdd(type, factory))
            {
                throw new GatewayConfigurationException($"Policy type '{type}' is registered more than once.");
            }

            _validators.Add(type, CreateValidator(factory));
        }

        var types = _factories.Keys.ToArray();
        Array.Sort(types, StringComparer.Ordinal);
        Types = Array.AsReadOnly(types);
    }

    /// <summary>Fabrikasız kayıt: politikasız snapshot derlenir, politika taşıyan her snapshot reddedilir.</summary>
    public static PolicyRegistry Empty { get; } = new([]);

    /// <summary>Kayıtlı türler, ordinal sıralı.</summary>
    public IReadOnlyList<string> Types { get; }

    public bool TryGet(string type, [NotNullWhen(true)] out IPolicyFactory? factory) =>
        _factories.TryGetValue(type, out factory);

    /// <summary>
    /// Core doğrulama hattının (<see cref="SnapshotCheck"/>) tür çözücüsü: tür kayıtlıysa fabrikanın bağlamlı
    /// <see cref="IPolicyFactory.Validate(System.Text.Json.JsonElement, string, PolicyValidationContext)"/>'i, değilse
    /// null. Doğrulayıcı kayıtta bir kez kurulur.
    /// </summary>
    internal PolicyConfigValidator? GetValidator(string type) => _validators.GetValueOrDefault(type);

    // Core'un doğrulama girdisi SPI bağlamına eşlenir (SPI 1.4, K-020, 6cM-3); kontrol düzlemi aynı eşlemeyi kullanır.
    // Bağlam her doğrulama çağrısında yenidir: fabrika onu saklamaz.
    private static PolicyConfigValidator CreateValidator(IPolicyFactory factory) =>
        (config, configPath, inputs) =>
            factory.Validate(config, configPath, new PolicyValidationContext { Truststores = inputs.Truststores });
}
