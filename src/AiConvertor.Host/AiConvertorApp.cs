using System.Collections;
using System.Reflection;
using AiConvertor.Agent;
using AiConvertor.Console;
using AiConvertor.ControlPlane.Hosting;
using AiConvertor.Core.Platform;
using AiConvertor.Core.Security;
using AiConvertor.Gateway.Hosting;
using AiConvertor.Host.Hosting;
using AiConvertor.Policies;

namespace AiConvertor.Host;

/// <summary>
/// Tek çalıştırılabilir dosyanın bileşimi: <c>AiConvertor:Role</c> yapılandırmasına göre hangi modüllerin çalışacağını
/// seçer (docs/mimari.md §3). Program ve testler uygulamayı buradan kurar ve çalıştırır.
/// </summary>
internal static class AiConvertorApp
{
    /// <summary>
    /// Çıkış kodu eşlemesinin rol bilgisi (<see cref="ProgramRunner"/>): rol modüllerinin yapılandırma istisnaları 2'dir;
    /// <c>all</c> rolünde gömülü worker'ın hatalı servisi de 1'dir.
    /// </summary>
    internal static readonly HostExitRules ExitRules = new(IsConfigurationError, HasFaultedService);

    private const string RoleKey = "AiConvertor:Role";
    private const string ProductDirectoryName = "AiConvertor";
    private const string KeyJournalDirectoryName = "tls-keys";
    private const string MissingRoleValueMessage = "Rol değeri eksik: --role";

    private const string RoleSwitch = "--role";
    private const string SlashRoleSwitch = "/role";
    private const string AllRole = "all";
    private const string ControlPlaneRole = "control-plane";
    private const string WorkerRole = "worker";
    private const string GatewayStandaloneRole = "gateway-standalone";

    // Komut satırı sağlayıcısı eşleme anahtarlarını büyük/küçük harf duyarsız karşılaştırır ve "/role"ü "--role" sayar.
    private static readonly Dictionary<string, string> RoleSwitchMappings = new(StringComparer.OrdinalIgnoreCase)
    {
        [RoleSwitch] = RoleKey,
    };

    internal enum HostRole
    {
        All,
        ControlPlane,
        Worker,
        GatewayStandalone,
    }

    /// <summary>
    /// Ürünün Windows Hizmeti kimliği (9M2-3): hizmet adı <c>AiConvertor</c>, olay günlüğü kaynağı <c>aiconvertor</c>.
    /// Değerler kurulum betiğinin (<c>deploy/windows/hizmet-kur.ps1</c>) <c>$HizmetAdi</c> ve <c>$OlayKaynagi</c>
    /// değerleriyle aynıdır.
    /// </summary>
    internal static ServiceIdentity ProductService { get; } = new("AiConvertor", "aiconvertor");

    /// <summary>
    /// <see cref="RunAsync(string[], TextWriter, TextWriter, Action?)"/>'in süreç hazırlığı olmayan biçimi; stdout
    /// <c>Console.Out</c>'tur. Süreç içi testler bu yolu kullanır.
    /// </summary>
    internal static Task<int> RunAsync(string[] args, TextWriter error) => RunAsync(args, System.Console.Out, error);

    /// <summary>
    /// <see cref="RunAsync(string[], TextWriter, TextWriter, Action?)"/>'in süreç hazırlığı olmayan biçimi. Süreç içi
    /// testler süreç geneli anahtar günlüğünü açmaz (T-M9d-07 Karar 5, pM-4).
    /// </summary>
    internal static Task<int> RunAsync(string[] args, TextWriter output, TextWriter error) =>
        RunAsync(args, output, error, prepareProcess: null);

    /// <summary>
    /// Süreç girişi. Önce hata yazıcısını sarar: süreç Windows Hizmeti olarak başlatıldıysa her hata satırı stderr'e ve
    /// olay günlüğüne yazılır (<see cref="ServiceHosting.ErrorWriter(TextWriter, bool, ServiceIdentity)"/>,
    /// <see cref="ProductService"/>). Sonra sırayla: argüman yalnız <c>--version</c> ise sürüm satırını
    /// <paramref name="output"/>'a yazar ve 0 döner; <c>--version</c> başka argümanla birlikteyse 2 döner
    /// (<see cref="ProgramRunner.TryRunVersionAsync"/>). İlk argüman <c>credentials</c> ise kimlik bilgisi komutunu
    /// çalıştırır (<see cref="CredentialsCommand.TryRunAsync"/>). Aksi halde <paramref name="prepareProcess"/>'i (null
    /// değilse) çağırır, uygulamayı kurar, çalıştırır ve sonucu çıkış koduna eşler. Sürüm ve kimlik bilgisi yolları
    /// hazırlık yapmaz. Program <see cref="PrepareProductProcess"/>'i yalnız ürünün kendi sürecinde verir
    /// (<see cref="IsProductProcess"/>); giriş noktasını başka bir süreçte çağıran araçlarda hazırlık null'dur.
    /// </summary>
    internal static async Task<int> RunAsync(string[] args, TextWriter output, TextWriter error, Action? prepareProcess)
    {
        var asService = ServiceHosting.IsWindowsService();
        error = ServiceHosting.ErrorWriter(error, asService, ProductService);
        return await ProgramRunner.TryRunVersionAsync(args, typeof(AiConvertorApp).Assembly, output, error)
            ?? await CredentialsCommand.TryRunAsync(args, output, error)
            ?? await ProgramRunner.RunAsync(
                () =>
                {
                    prepareProcess?.Invoke();
                    return Build(args, asService: asService);
                },
                ExitRules, error);
    }

    /// <summary>
    /// Ürün sürecinin hazırlığı (Program): Windows'ta <see cref="KeyJournalDirectory"/>'deki sahipsiz TLS anahtarlarını
    /// temizler ve sürecin anahtar günlüğünü açar (<see cref="PlatformChecks.PrepareProcess"/>; 9T3-4). Öteki sistemlerde
    /// etkisizdir. Program onu yalnız <see cref="IsProductProcess"/> doğruyken verir: hazırlık yalnız ürünün kendi
    /// sürecindedir.
    /// </summary>
    internal static void PrepareProductProcess() =>
        PlatformChecks.PrepareProcess(KeyJournalDirectory(), TlsCertificates.RemoveOrphanedKeys,
            TlsCertificates.EnableKeyJournal);

    /// <summary>
    /// Süreç ürünün kendi süreci mi: <paramref name="entryAssembly"/> (Program'da sürecin giriş derlemesi) Host
    /// derlemesiyse doğrudur. Tek dosya yayını, apphost, <c>dotnet &lt;dll&gt;</c> ve Windows Hizmeti bu durumdadır.
    /// Giriş noktasını başka bir süreçte çağıran araçlarda (<c>WebApplicationFactory</c>, EF ve OpenAPI araçlarının
    /// <c>HostFactoryResolver</c>'ı) giriş derlemesi aracınkidir; değer yanlıştır ve süreç hazırlığı yapılmaz
    /// (<see cref="PrepareProductProcess"/>). Null değer de yanlıştır: belirsiz bağlamda yıkıcı temizlik yapılmaz.
    /// Derlemeler nesne eşitliğiyle karşılaştırılır; ad ya da yol karşılaştırılmaz.
    /// </summary>
    internal static bool IsProductProcess(Assembly? entryAssembly) =>
        ReferenceEquals(entryAssembly, typeof(AiConvertorApp).Assembly);

    /// <summary>
    /// TLS anahtar günlüğünün dizini: <c>%LOCALAPPDATA%\AiConvertor\tls-keys</c> (sürecin hesabının yerel uygulama
    /// verisi).
    /// </summary>
    internal static string KeyJournalDirectory() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), ProductDirectoryName,
            KeyJournalDirectoryName);

    /// <summary>Kurulmuş uygulamayı çalıştırır ve sonucu çıkış koduna eşler; uygulamayı dispose etmez.</summary>
    internal static Task<int> RunAsync(WebApplication app, TextWriter error) =>
        ProgramRunner.RunAsync(app, ExitRules, error);

    /// <summary>
    /// Yapılandırma hatası (çıkış kodu 2) olan istisnalar: geçersiz rol, rol modüllerinin yapılandırma istisnaları ve
    /// barındırma ortamının hatası. Tür yalnız en dış istisnada aranır.
    /// </summary>
    internal static bool IsConfigurationError(Exception ex) =>
        ex is InvalidRoleException or GatewayConfigurationException or ControlPlaneConfigurationException
            or AgentConfigurationException or HostConfigurationException;

    /// <summary>
    /// Durmuş uygulamada hatayla biten bir barındırılan servis var mı: uygulamanın kendi servisleri ya da <c>all</c>
    /// rolünde gömülü worker uygulamasının servisleri (<see cref="WorkerPlaneService.WorkerFaulted"/>).
    /// </summary>
    internal static bool HasFaultedService(IServiceProvider services)
    {
        if (ProgramRunner.HasFaultedBackgroundService(services))
        {
            return true;
        }

        foreach (var service in services.GetServices<IHostedService>())
        {
            if (service is WorkerPlaneService { WorkerFaulted: true })
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Uygulamayı rolüne göre kurar; rol <c>--role &lt;rol&gt;</c>, <c>--role=&lt;rol&gt;</c> ya da
    /// <c>AiConvertor:Role</c> yapılandırmasıyla verilir, verilmezse <c>all</c>'dır (docs/senkron-protokolu.md "Roller ve
    /// bileşim"):
    /// <list type="bullet">
    /// <item><c>control-plane</c>: yönetim ve iç dinleyicili kontrol düzlemi; yönetim dinleyicisinde konsol
    /// (<c>/console</c>, K-037 (a)).</item>
    /// <item><c>worker</c>: trafik ve işletim dinleyicileri, politikalar ve Agent (<see cref="WorkerPlane"/>).</item>
    /// <item><c>all</c>: kontrol düzlemi ve konsol; worker düzlemi CP başladıktan sonra ikinci WebApplication olarak
    /// <see cref="WorkerPlaneService"/> ile başlar (K-016). Dönen uygulama CP'ninkidir.</item>
    /// <item><c>gateway-standalone</c>: snapshot'ı ve isteğe bağlı kimlik kümesini yerel dosyadan okuyan veri düzlemi.
    /// <c>Gateway:IdentitySetPath</c> yalnız bu rolde geçerlidir; öteki rollerde (<c>worker</c>, <c>all</c>,
    /// <c>control-plane</c>) verilirse <see cref="GatewayConfigurationException"/> fırlar.</item>
    /// </list>
    /// <paramref name="configureConfiguration"/> varsayılan kaynaklardan ve rol eşlemeli komut satırından sonra,
    /// <paramref name="configureServices"/> rolün kayıtlarından sonra çalışır; <c>all</c> rolünde ikisi de iki düzleme
    /// ayrı ayrı uygulanır. Testler bu yolla ortam değişkeni kaynaklarını kaldırır, sahte zaman, ad çözücü, hızlı parola
    /// hash'i ve loopback istisnası kaydeder (K-012). Geçersiz ya da değersiz rolde <see cref="InvalidRoleException"/>,
    /// yeniden yüklemesi açık kalan yapılandırmada <see cref="HostConfigurationException"/>, geçersiz yapılandırmada
    /// <see cref="GatewayConfigurationException"/>,
    /// <see cref="ControlPlaneConfigurationException"/> ya da <see cref="AgentConfigurationException"/> fırlatır.
    /// <para>
    /// Barındırma kuralları (<see cref="HostEnvironment"/>): Unix'te çalışma dizini <c>/</c> iken (systemd) ve içerik kökü
    /// verilmemişken içerik kökü ikili dizinidir; yapılandırma dosyalarının yeniden yüklemesi her rolde kapalıdır;
    /// journald'a bağlı stderr'de konsol logu systemd biçimindedir; konsol kuyruğu dolunca yeni satır düşer (her rolde
    /// <c>DropWrite</c>). <paramref name="currentDirectory"/> testler içindir; null ise sürecin çalışma dizinidir. İlk
    /// adım aynı anahtara giden (harfle ya da ayırıcıyla ayrışan) ortam değişkenlerini reddeder
    /// (<see cref="HostConfigurationException"/>); <paramref name="environmentVariables"/> testler içindir, null ise
    /// sürecin ortamıdır.
    /// </para>
    /// <para>
    /// <paramref name="asService"/> Windows Hizmeti barındırmasını seçer (<see cref="ServiceHosting.Configure"/>,
    /// <see cref="ProductService"/>); null ise süreç Windows'ta SCM tarafından başlatıldıysa doğrudur. Hizmet dışında olay
    /// günlüğü sağlayıcısı yoktur. Her rol bağlı dinleyicilerini başlayınca <c>ListenerBound</c> olayıyla raporlar
    /// (<see cref="ListenerReporting"/>).
    /// </para>
    /// <para>
    /// <c>all</c> rolünde hizmet davranışı (T-M9-05 Karar 5): hizmet yaşam döngüsü, hizmet adı ve çıkış kodu yalnız ana
    /// (CP) uygulamanındır. SCM'ye bağlanan ve durmayı bildiren odur. Worker düzleminin uygulaması hizmet yaşam döngüsü
    /// almaz; hizmet sürecinde yalnız olay günlüğü sağlayıcısını aynı kaynakla alır
    /// (<see cref="ServiceHosting.ConfigureEventLog"/>), böylece iki düzlemin uyarıları da olay günlüğüne gider. Worker
    /// düzlemi ana uygulamayla başlar ve durur. Hatayla biten Worker düzlemi ana uygulamanın çıkış kodunu 1 yapar
    /// (<see cref="HasFaultedService"/>).
    /// </para>
    /// <para>
    /// Ana uygulama başlayınca .NET ile işletim sisteminin yerel saat ofsetini bir kez karşılaştırır ve ayrışmayı uyarır
    /// (<see cref="PlatformChecks.WarnOnTimeZoneMismatchOnStart"/>). <paramref name="timeZoneCheck"/> testler içindir;
    /// null ise <see cref="TimeZoneConsistency.Check"/>'tir. Kurulum süreç hazırlığı yapmaz
    /// (<see cref="PrepareProductProcess"/>).
    /// </para>
    /// </summary>
    internal static WebApplication Build(string[] args, Action<IServiceCollection>? configureServices = null,
        Action<IConfigurationBuilder>? configureConfiguration = null, string? currentDirectory = null,
        IDictionary? environmentVariables = null, bool? asService = null,
        Func<DateTimeOffset, TimeZoneMismatch?>? timeZoneCheck = null)
    {
        HostEnvironment.RejectAmbiguousEnvironment(environmentVariables ?? Environment.GetEnvironmentVariables());
        ArgumentNullException.ThrowIfNull(args);
        RejectMissingRoleValue(args);

        var options = new WebApplicationOptions
        {
            Args = HostEnvironment.HostArgs(args),
            ContentRootPath = HostEnvironment.ResolveContentRoot(OperatingSystem.IsWindows(),
                currentDirectory ?? Environment.CurrentDirectory, AppContext.BaseDirectory,
                HostEnvironment.ConfiguredContentRoot(args)),
        };
        var builder = CreateBuilder(options, args, configureConfiguration);

        // Hizmet barındırması yalnız ana uygulamanındır: all rolünde Worker düzleminin builder'ı CreateBuilder'dan gelir ve
        // hizmet yaşam döngüsü almaz, yalnız olay günlüğünü alır (K-038 (f)).
        var isService = asService ?? ServiceHosting.IsWindowsService();
        ServiceHosting.Configure(builder, isService, ProductService);
        var role = ParseRole(builder.Configuration[RoleKey]);
        if (role != HostRole.GatewayStandalone)
        {
            // Yerel kimlik kümesi dosyası yalnız bağımsız gateway'indir: Worker'da kümeyi Agent getirir, kontrol düzlemi
            // Gateway kurmaz. Anahtar öteki rollerde sessizce yok sayılmaz (fail-closed); ret CP kurulmadan önce gelir.
            FileSnapshotSourceOptions.RejectIdentitySetPath(builder.Configuration);
        }

        WebApplication app;
        switch (role)
        {
            case HostRole.GatewayStandalone:
                app = BuildGatewayStandalone(builder, configureServices);
                break;
            case HostRole.Worker:
                app = WorkerPlane.Build(builder, configureServices);
                ListenerReporting.ReportGatewayOnStart(app, ListenerReport.Worker);
                break;
            case HostRole.ControlPlane:
                app = BuildControlPlane(builder, configureServices, addWorkerPlane: null);
                break;
            default:
                // Worker yapılandırması CP kurulmadan doğrulanır: hata Build'den fırlar, veri dizininde dosya oluşmaz.
                WorkerPlaneService.ValidateConfiguration(builder.Configuration, builder.Environment.ContentRootPath);
                app = BuildControlPlane(builder, configureServices,
                    controlPlane => AddWorkerPlaneService(controlPlane, args, configureServices, configureConfiguration,
                        isService));
                break;
        }

        // Denetim yalnız ana uygulamadadır: all rolünde Worker düzlemi aynı süreçtir ve uyarıyı yinelemez.
        PlatformChecks.WarnOnTimeZoneMismatchOnStart(app, timeZoneCheck ?? TimeZoneConsistency.Check);
        return app;
    }

    /// <summary>
    /// Rol değerini ordinal ve büyük/küçük harfe duyarlı olarak eşler; <c>null</c> <c>all</c>'dır. Tanınmayan değerde
    /// <see cref="InvalidRoleException"/> fırlatır.
    /// </summary>
    internal static HostRole ParseRole(string? value) => value switch
    {
        null or AllRole => HostRole.All,
        ControlPlaneRole => HostRole.ControlPlane,
        WorkerRole => HostRole.Worker,
        GatewayStandaloneRole => HostRole.GatewayStandalone,
        _ => throw new InvalidRoleException(
            $"Geçersiz rol: {value}. Geçerli roller: {AllRole}, {ControlPlaneRole}, {WorkerRole}, {GatewayStandaloneRole}"),
    };

    /// <summary>
    /// Değersiz rol anahtarını reddeder (fail-closed): komut satırı sağlayıcısı sondaki değersiz <c>--role</c>'ü sessizce
    /// atlar ve <c>--role --urls x</c>'te sonraki anahtarı değer sanar; ikisinde de rol sessizce <c>all</c> olurdu.
    /// Anahtar büyük/küçük harf duyarsızdır; sağlayıcı gibi <c>/role</c>'ü de <c>--role</c> sayar.
    /// </summary>
    internal static void RejectMissingRoleValue(IReadOnlyList<string> args)
    {
        ArgumentNullException.ThrowIfNull(args);
        for (var i = 0; i < args.Count; i++)
        {
            var arg = args[i];
            if (IsRoleSwitch(arg))
            {
                var value = i + 1 < args.Count ? args[i + 1] : null;
                if (string.IsNullOrEmpty(value) || value.StartsWith('-'))
                {
                    throw new InvalidRoleException(MissingRoleValueMessage);
                }
            }
            else if (arg.EndsWith('=') && IsRoleSwitch(arg[..^1]))
            {
                throw new InvalidRoleException(MissingRoleValueMessage);
            }
        }
    }

    // Öneksiz "role" anahtarı okunmaz: ROLE ortam değişkeni ya da başka bir kaynaktaki "role" rol seçmesin (M-8).
    // Eşleme ortam değişkenlerinden sonra eklenir; komut satırı her zaman kazanır. Kanca en son çalışır (T-3).
    // Yeniden yükleme argüman sırasına bırakılmaz: çerçevenin kurduğu dosya kaynaklarından biri yeniden yükleniyorsa
    // başlatma reddedilir (HostEnvironment.EnsureNoReload; HostConfigurationException, çıkış kodu 2).
    // journald kararı kancadan sonradır: testler JOURNAL_STREAM'i kancayla verir. Varsayılan konsol sağlayıcısı aynı
    // kalır, yalnız biçimlendiricisi ve dolu kuyruk davranışı (DropWrite, G-9) değişir; CP'nin log filtreleri korunur.
    // all rolünde worker düzlemi de bu yoldan kurulur: konsol kuralı iki düzlemde aynıdır.
    // Çerçevenin Windows'ta her sürece eklediği olay günlüğü sağlayıcısı iki düzlemde de kaldırılır; yalnız hizmet
    // sürecinde geri eklenir (K-038 (f); ServiceHosting).
    private static WebApplicationBuilder CreateBuilder(WebApplicationOptions options, string[] args,
        Action<IConfigurationBuilder>? configureConfiguration)
    {
        var builder = WebApplication.CreateBuilder(options);
        ServiceHosting.RemoveDefaultEventLog(builder.Logging);
        HostEnvironment.EnsureNoReload(builder.Configuration);
        builder.Configuration.AddCommandLine(args, RoleSwitchMappings);
        configureConfiguration?.Invoke(builder.Configuration);
        HostEnvironment.ConfigureConsole(builder.Logging, HostEnvironment.UseSystemdConsole(OperatingSystem.IsWindows(),
            builder.Configuration["JOURNAL_STREAM"], HostEnvironment.ReadStderrLinkTarget()));
        return builder;
    }

    private static WebApplication BuildGatewayStandalone(WebApplicationBuilder builder,
        Action<IServiceCollection>? configureServices)
    {
        builder.AddGatewayStandalone();
        builder.Services.AddPolicies();
        configureServices?.Invoke(builder.Services);
        var app = builder.Build();
        app.UseGatewayListeners();
        ListenerReporting.ReportGatewayOnStart(app, ListenerReport.Gateway);
        return app;
    }

    // Konsol CP düzleminin parçasıdır (K-037 (a)): aynı uygulamada, yönetim dinleyicisinde /console. /v1 hedefi CP'nin
    // bağlı yönetim dinleyicisidir; ilk /v1 çağrısında okunur.
    private static WebApplication BuildControlPlane(WebApplicationBuilder builder,
        Action<IServiceCollection>? configureServices, Action<WebApplicationBuilder>? addWorkerPlane)
    {
        builder.AddControlPlane();

        // Kontrol düzlemi fabrikaların yalnız Validate'ini çağırır; Policies modülüne başvurmadığı için kaydı Host yapar.
        builder.Services.AddPolicies();
        builder.Services.AddManagementConsole(new ManagementConsoleOptions
        {
            ApiTarget = provider => provider.GetRequiredService<ControlPlaneRuntimeInfo>().LocalManagementTarget,
        });
        addWorkerPlane?.Invoke(builder);
        configureServices?.Invoke(builder.Services);
        var app = builder.Build();
        app.UseControlPlane();
        app.UseManagementConsole();
        ListenerReporting.ReportControlPlaneOnStart(app);
        return app;
    }

    // Worker düzlemi CP'nin barındırılan servislerinden sonra kaydedilir: en son başlar (CP dinleyicileri bağlıyken) ve
    // CP'nin servislerinden önce durur. İkinci uygulama CP'ninkiyle aynı argümanlar, içerik kökü ve kancalarla kurulur;
    // yeniden yükleme onda da kapalıdır. Hizmet sürecinde olay günlüğünü alır, hizmet yaşam döngüsünü almaz.
    private static void AddWorkerPlaneService(WebApplicationBuilder builder, string[] args,
        Action<IServiceCollection>? configureServices, Action<IConfigurationBuilder>? configureConfiguration,
        bool asService)
    {
        var environment = builder.Environment;
        var options = new WebApplicationOptions
        {
            Args = HostEnvironment.HostArgs(args),
            ApplicationName = environment.ApplicationName,
            EnvironmentName = environment.EnvironmentName,
            ContentRootPath = environment.ContentRootPath,
        };
        builder.Services.AddSingleton(provider => new WorkerPlaneService(
            () =>
            {
                var workerBuilder = CreateBuilder(options, args, configureConfiguration);
                ServiceHosting.ConfigureEventLog(workerBuilder.Logging, asService, ProductService);
                return workerBuilder;
            },
            configureServices,
            provider.GetRequiredService<ControlPlaneRuntimeInfo>(),
            provider.GetRequiredService<IHostApplicationLifetime>()));
        builder.Services.AddHostedService(provider => provider.GetRequiredService<WorkerPlaneService>());
    }

    private static bool IsRoleSwitch(string arg) =>
        string.Equals(arg, RoleSwitch, StringComparison.OrdinalIgnoreCase)
        || string.Equals(arg, SlashRoleSwitch, StringComparison.OrdinalIgnoreCase);
}
