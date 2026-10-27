using AiConvertor.ControlPlane.Configuration;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.Core.Configuration;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Deployment;

/// <summary>
/// Dağıtımın snapshot'ını kurar (K-021): ortam tanımı, sistem geneli hata şablonları, proxy'lerin ve endpoint'lerinin
/// <c>global_policies</c> ile andığı global politikalar (sistem listesindeki sırayla), verilen proxy listesi ve bunların
/// başvurduğu değişkenler. Kullanılmayan global politika snapshot'a girmez; böylece başka bir ortam için eklenmiş politika
/// bu ortamın dağıtımını kırmaz ve değişkenleri (secret'lar dahil) bu ortamın revizyonuna girmez (MR-4, MR-15).
/// Snapshot çözülmemiştir; <c>${…}</c> başvuruları olduğu gibi kalır.
/// </summary>
internal sealed class SnapshotComposer(VariableStore variables, ILogger<SnapshotComposer> logger)
{
    /// <summary>
    /// Snapshot'ı <paramref name="tx"/>'in gördüğü güncel durumdan kurar. Ayar hiç yazılmadıysa global politikalar
    /// <c>[]</c>, hata şablonları <c>{}</c>'dir. Anılan ama sistem listesinde olmayan global politika süzgeçte bir şey
    /// eklemez; doğrulama onu <c>unknown_global_policy</c> olarak raporlar. <c>variables</c> yalnız süzülmüş snapshot'ın
    /// başvurduğu adları taşır (MR-15 en az yetki); tanımsız başvuru doğrulamada <c>undefined_variable</c> olur. Proxy
    /// sırası korunur.
    /// </summary>
    /// <exception cref="InvalidOperationException">Ortam belgesi yok ya da bir belge okunamıyor (fail-closed).</exception>
    public async Task<ConfigSnapshot> ComposeAsync(IConfigTransaction tx, string environment, long revision,
        IReadOnlyList<ApiProxy> proxies, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(tx);
        ArgumentException.ThrowIfNullOrEmpty(environment);
        ArgumentNullException.ThrowIfNull(proxies);

        var stored = await tx.GetDocumentAsync(DocumentKinds.Environment, "", environment, ct)
            ?? throw new InvalidOperationException("The environment document does not exist.");
        var globalPolicies = SystemSettingsEndpoints.Read(
            await tx.GetDocumentAsync(DocumentKinds.Settings, "", DocumentKinds.GlobalPoliciesId, ct),
            SystemSettingsEndpoints.GlobalPolicies, logger);
        var errorTemplates = SystemSettingsEndpoints.Read(
            await tx.GetDocumentAsync(DocumentKinds.Settings, "", DocumentKinds.ErrorMessagesId, ct),
            SystemSettingsEndpoints.ErrorMessages, logger);

        var snapshot = new ConfigSnapshot
        {
            SchemaVersion = SnapshotSerializer.CurrentSchemaVersion,
            Revision = revision,
            Environment = EnvironmentEndpoints.ReadEnvironment(stored, logger),
            Policies = ReferencedPolicies(globalPolicies, proxies),
            ErrorTemplates = errorTemplates,
            Proxies = proxies,
        };
        var referenced = await variables.ResolveForEnvironmentAsync(
            tx, environment, VariableResolver.CollectReferences(snapshot), ct);
        return snapshot with { Variables = referenced };
    }

    /// <summary>
    /// Sistem listesinden yalnız proxy'lerin ya da endpoint'lerinin andığı tanımlar; sıra sistem listesinin sırasıdır ve
    /// her tanım bir kez girer. Kök politika yalnız anıldığında uygulandığı için süzgeç davranışı değiştirmez.
    /// </summary>
    private static IReadOnlyList<PolicyDefinition> ReferencedPolicies(IReadOnlyList<PolicyDefinition> globalPolicies,
        IReadOnlyList<ApiProxy> proxies)
    {
        if (globalPolicies.Count == 0)
        {
            return [];
        }

        var referenced = new HashSet<string>(StringComparer.Ordinal);
        foreach (var proxy in proxies)
        {
            referenced.UnionWith(proxy.GlobalPolicies);
            foreach (var endpoint in proxy.Endpoints)
            {
                referenced.UnionWith(endpoint.GlobalPolicies);
            }
        }

        return [.. globalPolicies.Where(policy => referenced.Contains(policy.Id))];
    }
}
