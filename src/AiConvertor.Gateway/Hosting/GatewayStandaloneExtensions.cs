using AiConvertor.Core.Sync;
using AiConvertor.Gateway.Snapshots;
using AiConvertor.Gateway.Testing;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AiConvertor.Gateway.Hosting;

/// <summary>
/// <c>gateway-standalone</c> rolünün bileşimi: trafik hattı, dinleyici katmanı, yerel dosyadan snapshot kaynağı ve
/// isteğe bağlı yerel kimlik kümesi kaynağı (docs/mimari.md §3). Kontrol düzlemi gerekmez. Uygulama hattı
/// <see cref="GatewayListenerExtensions.UseGatewayListeners"/> ile bağlanır.
/// </summary>
public static class GatewayStandaloneExtensions
{
    /// <summary>
    /// <see cref="FileSnapshotSourceOptions"/>'ı okur ve dosya kaynağını barındırılan servis olarak kaydeder. Kaynak,
    /// derleme ve takası DI'daki etkinleştiriciye devreder: dosyadan ve <c>ISnapshotActivator</c>'dan gelen takaslar
    /// aynı hedef durumu kaydını ve aynı kilidi paylaşır. Dosya başlangıçta yoksa ya da geçersizse süreç çalışır ama
    /// hazır olmaz ve yoklama sürer. <see cref="FileSnapshotSourceOptions.IdentitySetPath"/> verilmişse kimlik kümesi
    /// dosyası kaynağı da kaydedilir; kümeyi DI'daki <see cref="IIdentityActivator"/> (Host'ta Policies) etkinleştirir.
    /// Geçersiz yapılandırmada <see cref="GatewayConfigurationException"/> fırlatır.
    /// <see cref="GatewayServiceCollectionExtensions.AddGateway(IServiceCollection, IConfiguration)"/> ayrıca
    /// çağrılmalıdır.
    /// </summary>
    public static WebApplicationBuilder AddFileSnapshotSource(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        var options = FileSnapshotSourceOptions.Load(builder.Configuration, builder.Environment.ContentRootPath);

        // Bağımlılıklar servis oluşturulurken çözülür; AddGateway'den sonra yapılan kayıtlar (ör. testlerde sahte
        // TimeProvider) kazanır.
        builder.Services.AddHostedService(sp => new FileSnapshotSource(
            options.SnapshotPath,
            options.PollInterval,
            sp.GetRequiredService<GatewaySnapshotActivator>(),
            sp.GetRequiredService<SnapshotHolder>(),
            sp.GetRequiredService<TimeProvider>(),
            sp.GetRequiredService<ILogger<FileSnapshotSource>>()));

        // Snapshot kaynağından sonra kaydedilir: kimlik kümesinin ortamı etkin snapshot'ınkiyle karşılaştırılır. Test
        // kancası yalnız testlerin açık kaydıyla vardır (mimari §5 "Test kancaları"); ürün onu kaydetmez.
        if (options.IdentitySetPath is { } identitySetPath)
        {
            builder.Services.AddHostedService(sp => new FileIdentitySetSource(
                identitySetPath,
                options.PollInterval,
                sp.GetRequiredService<IIdentityActivator>(),
                sp.GetRequiredService<SnapshotHolder>(),
                sp.GetRequiredService<TimeProvider>(),
                sp.GetRequiredService<ILogger<FileIdentitySetSource>>(),
                sp.GetService<IdentitySetSourceTestHook>()));
        }

        return builder;
    }

    /// <summary>
    /// Sırasıyla <see cref="GatewayServiceCollectionExtensions.AddGateway(IServiceCollection, IConfiguration)"/> (yanıt
    /// ön okumasının anahtarını okur), <see cref="GatewayListenerExtensions.AddGatewayListeners"/> ve
    /// <see cref="AddFileSnapshotSource"/>'u çağırır. Yapılandırma hataları burada, uygulama kurulmadan fırlar.
    /// </summary>
    public static WebApplicationBuilder AddGatewayStandalone(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        builder.Services.AddGateway(builder.Configuration);
        builder.AddGatewayListeners();
        builder.AddFileSnapshotSource();
        return builder;
    }
}
