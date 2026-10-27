using System.Text.Encodings.Web;
using System.Text.Unicode;
using AiConvertor.Console.Api;
using AiConvertor.Console.Session;
using AiConvertor.Console.Text;
using AiConvertor.Core.Security;
using AiConvertor.Core.Testing;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.WebEncoders;

namespace AiConvertor.Console;

/// <summary>Yönetim konsolunun DI kaydı (K-037 (a)); Host kontrol düzleminin kabına ekler.</summary>
public static class ConsoleServiceCollectionExtensions
{
    /// <summary>Antiforgery çerezinin adı; yolu <c>/console</c>'dur.</summary>
    internal const string AntiforgeryCookieName = "aic_console_af";

    /// <summary>Form değerinin üst sınırı (6 MiB): JSON düzenleyicisinin gövdesi.</summary>
    internal const int FormValueLengthLimit = 6_291_456;

    /// <summary>Çok parçalı form gövdesinin üst sınırı (8 MiB): yönetim dinleyicisinin gövde sınırı.</summary>
    internal const long FormMultipartBodyLengthLimit = 8_388_608;

    /// <summary>Çerçevenin Data Protection anahtar halkası ön yükleme hizmetinin tip adı (internal).</summary>
    private const string KeyRingPreloadType = "Microsoft.AspNetCore.DataProtection.Internal.DataProtectionHostedService";

    /// <summary>
    /// Konsolun servislerini kaydeder: süreç başına giriş aktarım anahtarı (<see cref="ConsoleRelayKey"/>; yoksa),
    /// <c>/v1</c> handler kaynağı ve paylaşılan kanal (<see cref="ConsoleApiChannel"/>; uygulama durunca bırakılır),
    /// istek başına <c>/v1</c> istemcisi ve oturum (<see cref="ManagementApiClient"/>, <see cref="ConsoleSession"/>),
    /// <see cref="IHttpContextAccessor"/>, <see cref="TimeProvider.System"/> (yoksa), dil kataloğu, yalnız statik SSR
    /// Razor bileşenleri, antiforgery (<c>aic_console_af</c>, Path <c>/console</c>, SameSite Strict, HttpOnly, HTTPS'te
    /// Secure) ve onun tek ek veri sağlayıcısı (<see cref="ConsoleAntiforgeryData"/>; form belirteci oturuma bağlıdır),
    /// bellek içi Data Protection anahtar halkası (K-006; yeniden başlatmada oturumlar düşer), Türkçe harfleri
    /// kodlamayan HTML kodlayıcısı ve form sınırları. Çerçevenin varsayılan anahtar halkası ön yükleme hizmetini
    /// (<see cref="KeyRingPreloadType"/>) kaldırır; varsayılan halka kurulmaz ve diske anahtar yazılmaz.
    /// </summary>
    /// <exception cref="ArgumentNullException">
    /// Bir argüman ya da <see cref="ManagementConsoleOptions.ApiTarget"/> null.
    /// </exception>
    public static IServiceCollection AddManagementConsole(this IServiceCollection services, ManagementConsoleOptions options)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.ApiTarget, nameof(options));

        services.AddSingleton(options);
        services.TryAddSingleton(ConsoleRelayKey.Create());
        services.TryAddSingleton(TimeProvider.System);
        // Test seçeneğini yalnız testler açıkça kaydeder (K-029 emsali); yapılandırmadan okunmaz.
        services.AddSingleton(provider => ConsoleApiHandlerSource.ForTarget(
            options.ApiTarget(provider), provider.GetService<LocalApiChannelTestOptions>()));
        services.AddSingleton<ConsoleApiChannel>();
        services.AddHttpContextAccessor();
        services.AddScoped<ConsoleSession>();
        services.AddScoped<ManagementApiClient>();
        services.AddScoped<ConsoleText>();

        services.AddRazorComponents();
        services.AddAntiforgery(antiforgery =>
        {
            antiforgery.Cookie.Name = AntiforgeryCookieName;
            antiforgery.Cookie.Path = "/console";
            antiforgery.Cookie.SameSite = SameSiteMode.Strict;
            antiforgery.Cookie.HttpOnly = true;
            antiforgery.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
        });
        // G-2: AddAntiforgery varsayılan sağlayıcıyı TryAdd ile kaydeder; belirteç üreticisi tek sağlayıcı alır. Önceki
        // kayıtlar silinir, böylece konsolun sağlayıcısı kayıt sırasından bağımsız tektir.
        services.RemoveAll<IAntiforgeryAdditionalDataProvider>();
        services.AddSingleton<IAntiforgeryAdditionalDataProvider, ConsoleAntiforgeryData>();
        services.AddDataProtection().UseEphemeralDataProtectionProvider();
        services.AddWebEncoders(encoders => encoders.TextEncoderSettings = new TextEncoderSettings(UnicodeRanges.All));
        services.Configure<FormOptions>(form =>
        {
            form.ValueLengthLimit = FormValueLengthLimit;
            form.MultipartBodyLengthLimit = FormMultipartBodyLengthLimit;
        });

        // Varsayılan anahtar halkasını hiçbir bileşen kullanmaz (konsol bellek içi sağlayıcıyla, CP bearer token'la
        // çalışır); çerçevenin ön yüklemesi onu yine de başlangıçta kurar ve profile anahtar yazar ya da uyarı üretir. Ön
        // yükleme kaldırılır (T-M9d-07). Bütün AddDataProtection çağrılarından (CP'nin AddAuthentication'ı, antiforgery,
        // Razor bileşenleri, yukarıdaki kayıt) sonradır; tip internal olduğu için adıyla eşlenir.
        foreach (var preload in services.Where(IsKeyRingPreload).ToList())
        {
            services.Remove(preload);
        }

        return services;
    }

    // Anahtarlı kayıtta ImplementationType okunamaz; çerçeve ön yüklemeyi anahtarsız ekler.
    private static bool IsKeyRingPreload(ServiceDescriptor descriptor) =>
        descriptor.ServiceType == typeof(IHostedService) && !descriptor.IsKeyedService
        && string.Equals(descriptor.ImplementationType?.FullName, KeyRingPreloadType, StringComparison.Ordinal);
}
