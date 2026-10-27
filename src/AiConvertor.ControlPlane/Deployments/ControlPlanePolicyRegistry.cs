using AiConvertor.ControlPlane.Hosting;
using AiConvertor.Core.Configuration;
using AiConvertor.Spi.Policies;

namespace AiConvertor.ControlPlane.Deployment;

/// <summary>
/// Dağıtım doğrulamasının politika türü kaydı (FR-4.1, K-020): DI'daki <see cref="IPolicyFactory"/>'lerden tür →
/// doğrulayıcı haritası. Kontrol düzlemi fabrikaların yalnız bağlamlı <c>Validate</c>'ini (SPI 1.4) çağırır;
/// <see cref="IPolicyFactory.Create"/> hiç çağrılmaz. Fabrikaları Host ve testler <c>AddPolicies</c> ile kaydeder;
/// kontrol düzlemi Policies modülüne başvurmaz. Harita başlatıcıda kurulur (<see cref="Initialize"/>); ondan önce
/// <see cref="GetValidator"/> <see cref="InvalidOperationException"/> verir.
/// </summary>
internal sealed class ControlPlanePolicyRegistry(IEnumerable<IPolicyFactory> factories)
{
    private Dictionary<string, PolicyConfigValidator>? _validators;

    /// <summary>
    /// Haritayı kurar. Null fabrika, kimlik kuralına (<see cref="ConfigNames.IsIdentifier"/>) uymayan ya da yinelenen
    /// tür başlatmayı <see cref="ControlPlaneConfigurationException"/> ile durdurur (fail-closed): Worker aynı kaydı
    /// reddederdi ve kontrol düzleminin kabul ettiği snapshot Worker'da derlenemezdi.
    /// </summary>
    internal void Initialize()
    {
        var validators = new Dictionary<string, PolicyConfigValidator>(StringComparer.Ordinal);
        foreach (var factory in factories)
        {
            if (factory is null)
            {
                throw new ControlPlaneConfigurationException("A registered policy factory is null.");
            }

            // Geçersiz tür adı denetim karakteri taşıyabilir; mesaja fabrikanın CLR tip adı yazılır.
            var type = factory.Type;
            if (!ConfigNames.IsIdentifier(type))
            {
                throw new ControlPlaneConfigurationException(
                    $"Policy factory {factory.GetType().FullName} must declare a type of 1-64 characters of a-z, 0-9 " +
                    "or '-'.");
            }

            // Core'un doğrulama girdisi SPI bağlamına eşlenir (SPI 1.4, K-020, 6cM-3); Worker'ın kaydı aynı eşlemeyi
            // kullanır. Bağlam her doğrulama çağrısında yenidir: fabrika onu saklamaz.
            if (!validators.TryAdd(type, (config, configPath, inputs) => factory.Validate(config, configPath,
                    new PolicyValidationContext { Truststores = inputs.Truststores })))
            {
                throw new ControlPlaneConfigurationException($"Policy type '{type}' is registered more than once.");
            }
        }

        Volatile.Write(ref _validators, validators);
    }

    /// <summary>
    /// Core doğrulama hattının (<see cref="SnapshotCheck"/>) tür çözücüsü: tür kayıtlıysa fabrikanın doğrulayıcısı,
    /// değilse null (snapshot <c>unknown_policy_type</c> ile reddedilir).
    /// </summary>
    public PolicyConfigValidator? GetValidator(string type)
    {
        var validators = Volatile.Read(ref _validators)
            ?? throw new InvalidOperationException("The policy registry is not initialized; the control plane has not started.");
        return validators.GetValueOrDefault(type);
    }
}
