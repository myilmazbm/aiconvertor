using System.Globalization;
using System.Net;
using System.Net.Sockets;
using AiConvertor.Agent;
using AiConvertor.ControlPlane.Hosting;
using AiConvertor.Gateway.Forwarding;
using AiConvertor.Gateway.Hosting;
using AiConvertor.Host.Hosting;

namespace AiConvertor.Host;

/// <summary>
/// <c>all</c> rolünde worker düzlemini kontrol düzlemiyle aynı süreçte, ikinci bir WebApplication olarak (kendi
/// Kestrel'i ve DI kabıyla) çalıştırır (K-016, docs/senkron-protokolu.md "Roller ve bileşim"). CP'nin DI'ındadır.
/// <list type="bullet">
/// <item>CP dinleyicileri bağlandıktan sonra (<see cref="StartedAsync"/>) worker uygulamasını kurar, başlatır ve
/// dinleyicilerini raporlar (<see cref="ListenerReporting"/>).
/// Yapılandırmada yoksa <c>Agent:ControlPlaneUrl</c> CP'nin iç adresine, <c>Agent:DataDirectory</c>
/// <c>&lt;CP veri dizini&gt;/agent</c>'a ayarlanır. Düzlemler birbirine yalnız iç protokolle bağlanır.</item>
/// <item>Worker'ın başlatma hatası <see cref="StartedAsync"/>'ten fırlar; süreç durur (fail-closed).</item>
/// <item>Düzlemler birlikte durur: worker kendiliğinden durursa CP'ye <c>StopApplication</c> verilir; CP dururken
/// worker durdurulup dispose edilir. Worker'da hatayla biten bir barındırılan servis <see cref="WorkerFaulted"/>'ta
/// kalır; süreç 1 koduyla çıkar.</item>
/// </list>
/// </summary>
internal sealed class WorkerPlaneService : IHostedLifecycleService, IAsyncDisposable
{
    internal const string ControlPlaneUrlKey = "Agent:ControlPlaneUrl";
    internal const string DataDirectoryKey = "Agent:DataDirectory";
    internal const string AgentDirectoryName = "agent";

    /// <summary>
    /// Erken doğrulamada <c>Agent:ControlPlaneUrl</c> yerine kullanılan adres: gerçek adres CP'nin iç portu bağlanınca
    /// belli olur; doğrulama yalnız diğer anahtarlar içindir.
    /// </summary>
    internal const string PlaceholderControlPlaneUrl = "https://127.0.0.1:1";

    private readonly Func<WebApplicationBuilder> _createBuilder;
    private readonly Action<IServiceCollection>? _configureServices;
    private readonly ControlPlaneRuntimeInfo _runtimeInfo;
    private readonly IHostApplicationLifetime _controlPlaneLifetime;
    private WebApplication? _worker;
    private Task? _shutdown;
    private CancellationTokenRegistration _stoppedRegistration;
    private bool _stopping;
    private bool _workerFaulted;

    /// <param name="createBuilder">CP'ninkiyle aynı argümanlar, içerik kökü ve yapılandırma kancasıyla builder kurar.</param>
    /// <param name="configureServices">Worker kayıtlarından sonra worker kabına uygulanır.</param>
    /// <param name="runtimeInfo">CP'nin bağlanmış iç adresi ve veri dizini.</param>
    /// <param name="controlPlaneLifetime">CP'nin ömrü; worker kendiliğinden durunca CP de durdurulur.</param>
    public WorkerPlaneService(Func<WebApplicationBuilder> createBuilder, Action<IServiceCollection>? configureServices,
        ControlPlaneRuntimeInfo runtimeInfo, IHostApplicationLifetime controlPlaneLifetime)
    {
        ArgumentNullException.ThrowIfNull(createBuilder);
        ArgumentNullException.ThrowIfNull(runtimeInfo);
        ArgumentNullException.ThrowIfNull(controlPlaneLifetime);

        _createBuilder = createBuilder;
        _configureServices = configureServices;
        _runtimeInfo = runtimeInfo;
        _controlPlaneLifetime = controlPlaneLifetime;
    }

    /// <summary>Çalışan worker uygulaması; başlamadan önce ve durduktan sonra null. Testlerin worker kabına yoludur.</summary>
    internal WebApplication? WorkerApplication => Volatile.Read(ref _worker);

    /// <summary>
    /// Durdurulan worker uygulamasında hatayla biten bir barındırılan servis vardı. Worker dispose edilmeden önce
    /// belirlenir; CP'nin çıkış kodu (1) bundan okunur.
    /// </summary>
    internal bool WorkerFaulted => Volatile.Read(ref _workerFaulted);

    /// <summary>
    /// Worker yapılandırmasını CP kurulmadan doğrular: dinleyici adresleri, yanıt ön okumasının açma anahtarı
    /// (<c>Gateway:ResponseReadAhead:Enabled</c>) ve Agent ayarları. <c>Agent:ControlPlaneUrl</c>
    /// yoksa yer tutucu adresle doğrulanır. Geçersiz değerde <see cref="GatewayConfigurationException"/> ya da
    /// <see cref="AgentConfigurationException"/> fırlatır.
    /// </summary>
    internal static void ValidateConfiguration(IConfiguration configuration, string contentRootPath)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        _ = GatewayListenerOptions.Load(configuration);

        // Anahtar süreç düzeyindedir (T-M9c-DZ-03); bozuk değer CP'nin veri dizinine dokunmadan başlatmayı durdurur.
        _ = ResponseReadAheadOptions.Load(configuration);
        _ = AgentOptions.Load(
            key => string.Equals(key, ControlPlaneUrlKey, StringComparison.Ordinal)
                ? configuration[key] ?? PlaceholderControlPlaneUrl
                : configuration[key],
            contentRootPath);
    }

    /// <summary>
    /// CP'nin iç adresi: iki joker adres de IPv4 loopback'e çevrilir (<c>0.0.0.0</c> ve <c>::</c> →
    /// <c>127.0.0.1</c>); diğer adresler olduğu gibi, IPv6 köşeli parantezle yazılır. <c>::</c> için <c>[::1]</c>
    /// seçilmez: Kestrel <c>::</c>'yu DualMode açar, böylece 127.0.0.1 de dinlenir; <c>::1</c> ise Linux'ta IPv6
    /// sysctl ile kapatılınca kalkar ve gömülü Worker CP'ye bağlanamazdı.
    /// </summary>
    internal static string ControlPlaneUrl(IPEndPoint endPoint)
    {
        ArgumentNullException.ThrowIfNull(endPoint);

        var address = endPoint.Address;
        if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any))
        {
            address = IPAddress.Loopback;
        }

        var host = address.AddressFamily == AddressFamily.InterNetworkV6 ? "[" + address + "]" : address.ToString();
        return string.Create(CultureInfo.InvariantCulture, $"https://{host}:{endPoint.Port}");
    }

    public Task StartingAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task StartAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <summary>CP dinleyicileri bağlıyken worker uygulamasını kurar ve başlatır; hata buradan fırlar.</summary>
    public async Task StartedAsync(CancellationToken cancellationToken)
    {
        var builder = _createBuilder();
        AddDerivedSettings(builder.Configuration);
        var worker = WorkerPlane.Build(builder, _configureServices);
        try
        {
            await worker.StartAsync(cancellationToken);
        }
        catch
        {
            await worker.DisposeAsync();
            throw;
        }

        // Worker uygulaması RunAsync'teki gibi kendi StopApplication'ında durur; durunca CP'ye haber verilir.
        _stoppedRegistration = worker.Lifetime.ApplicationStopped.Register(OnWorkerStopped);
        _shutdown = worker.WaitForShutdownAsync(CancellationToken.None);
        Volatile.Write(ref _worker, worker);

        // Dinleyici raporu worker kaydedildikten sonra yazılır: rapor hata verse de worker izlenir ve CP'yle durur.
        ListenerReporting.WriteGateway(worker, ListenerReport.Worker);
    }

    /// <summary>CP dururken, CP'nin dinleyicileri kapanmadan önce worker'ı durdurur ve dispose eder.</summary>
    public Task StoppingAsync(CancellationToken cancellationToken)
    {
        Volatile.Write(ref _stopping, true);
        return StopWorkerAsync(cancellationToken);
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task StoppedAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <summary>CP durdurulmadan dispose edilirse worker da durdurulur; portlar açık kalmaz.</summary>
    public async ValueTask DisposeAsync()
    {
        Volatile.Write(ref _stopping, true);
        await StopWorkerAsync(CancellationToken.None);
    }

    private void AddDerivedSettings(ConfigurationManager configuration)
    {
        var settings = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        if (configuration[ControlPlaneUrlKey] is null)
        {
            settings[ControlPlaneUrlKey] = ControlPlaneUrl(_runtimeInfo.InternalEndPoint);
        }

        if (configuration[DataDirectoryKey] is null)
        {
            settings[DataDirectoryKey] = Path.Combine(_runtimeInfo.DataDirectory, AgentDirectoryName);
        }

        if (settings.Count > 0)
        {
            configuration.AddInMemoryCollection(settings);
        }
    }

    private void OnWorkerStopped()
    {
        // Yalnız worker kendiliğinden durduysa: CP'nin kapanışı worker'ı zaten durdurur.
        if (!Volatile.Read(ref _stopping) && !_controlPlaneLifetime.ApplicationStopping.IsCancellationRequested)
        {
            _controlPlaneLifetime.StopApplication();
        }
    }

    private async Task StopWorkerAsync(CancellationToken cancellationToken)
    {
        if (Interlocked.Exchange(ref _worker, null) is not { } worker)
        {
            return;
        }

        try
        {
            worker.Lifetime.StopApplication();
            await _shutdown!.WaitAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Kapanış süresi aşıldı; kalan bağlantılar dispose ile kesilir.
        }
        finally
        {
            await _stoppedRegistration.DisposeAsync();

            // Worker'ın DI kabı dispose'dan sonra servis çözümleyemez; denetim ondan öncedir.
            if (ProgramRunner.HasFaultedBackgroundService(worker.Services))
            {
                Volatile.Write(ref _workerFaulted, true);
            }

            await worker.DisposeAsync();
        }
    }
}
