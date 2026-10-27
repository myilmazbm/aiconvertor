using System.Globalization;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.AspNetCore.Connections;
using Microsoft.Extensions.Hosting.WindowsServices;

namespace AiConvertor.Host.Hosting;

/// <summary>
/// Sürecin çıkış kodu sözleşmesi (K-011 notu): servis yöneticileri (systemd <c>Restart=on-failure</c>,
/// <c>RestartPreventExitStatus=2</c>; Windows Hizmeti kurtarma eylemleri) sonucu yalnız koddan okur. Bu yüzden hiçbir
/// istisna süreçten taşmaz: taşan istisna <c>abort()</c> ile (134, çekirdek dökümü) biterdi. stderr'e yığın izi değil
/// tek satırlık mesaj yazılır. Windows Hizmeti olarak çalışan süreçte 0 ve 1 SCM'ye hizmetin durma bildirimiyle gider
/// (<see cref="ServiceHosting.RegisterExitCode"/>). Rol tiplerine başvurmaz; rol bilgisi <see cref="HostExitRules"/> ile
/// gelir.
/// </summary>
internal static class ProgramRunner
{
    /// <summary>Normal durma; başlatma sırasında gelen durdurma isteği (SIGTERM) dahil.</summary>
    internal const int Success = 0;

    /// <summary>Beklenmeyen hata ya da hatayla biten barındırılan servis; yeniden başlatma işe yarayabilir.</summary>
    internal const int Failure = 1;

    /// <summary>Yapılandırma hatası; yeniden başlatmak düzeltmez.</summary>
    internal const int ConfigurationError = 2;

    /// <summary>Dinleyici bağlanamadı (port kullanımda, adres yok, yetki yok); geçici olabilir.</summary>
    internal const int BindFailure = 3;

    internal const string FaultedServiceMessage = "A background service stopped with an error; see the log.";

    /// <summary>Sürüm seçeneği; büyük/küçük harf duyarsız eşlenir.</summary>
    internal const string VersionOption = "--version";

    internal const string VersionAloneMessage = "The --version option must be used alone.";

    // İstisna zincirinde en dıştakinin altında taranan en büyük iç içelik; döngüsel ya da çok derin zincire karşı sınır.
    private const int MaxBindFailureDepth = 16;

    /// <summary>
    /// Sürüm seçeneği (K-038 (d)): argüman yalnız <see cref="VersionOption"/> ise <paramref name="output"/>'a tek satır
    /// (<see cref="VersionLine"/>) yazar ve 0 döner. Seçenek başka argümanla birlikteyse <paramref name="error"/>'a
    /// <see cref="VersionAloneMessage"/> yazar ve 2 döner. Seçenek yoksa null döner; çağıran uygulamayı kurar. Sürüm yolu
    /// uygulamayı kurmaz, yapılandırma ve ortam okumaz.
    /// </summary>
    internal static async Task<int?> TryRunVersionAsync(IReadOnlyList<string>? args, Assembly product,
        TextWriter output, TextWriter error)
    {
        ArgumentNullException.ThrowIfNull(product);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);

        // Null argüman dizisinin hatası kurulum yolundadır (çıkış kodu 1); burada değerlendirilmez.
        if (args is null || !args.Any(IsVersionOption))
        {
            return null;
        }

        if (args.Count != 1)
        {
            await WriteLineAsync(error, VersionAloneMessage);
            return ConfigurationError;
        }

        await output.WriteLineAsync(VersionLine(product));
        return Success;
    }

    /// <summary>
    /// Sürüm satırı: <c>&lt;ürün&gt; &lt;AssemblyInformationalVersion&gt; (.NET &lt;çalışma zamanı&gt;; &lt;RID&gt;)</c>.
    /// Tek dosya yayınında çalışma zamanı ikiliye gömülü olandır; makinede kurulu sürümden farklı olabilir.
    /// </summary>
    internal static string VersionLine(Assembly product)
    {
        ArgumentNullException.ThrowIfNull(product);
        var name = product.GetName();
        var version = product.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
            ?? name.Version?.ToString() ?? "0.0.0";
        return string.Create(CultureInfo.InvariantCulture,
            $"{name.Name} {version} (.NET {Environment.Version}; {RuntimeInformation.RuntimeIdentifier})");
    }

    /// <summary>
    /// Uygulamayı kurar ve çalıştırır. Kurulumdaki yapılandırma hatası ve <see cref="InvalidDataException"/> (çerçeve
    /// okunamayan ya da bozuk yapılandırma dosyasını bununla sarar) 2'dir; böylece servis yöneticisi bozuk bir dosyada
    /// yeniden başlatma döngüsüne girmez. Diğer kurulum hataları 1'dir. Kurulan uygulama burada dispose edilir. Dispose
    /// hatası stderr'e sabit iletiyle (<see cref="DisposeFailedMessage"/>) yazılır ve çalıştırma sonucunu ezmez: 1, 2 ve 3
    /// korunur, yalnız 0 1 olur.
    /// </summary>
    internal static async Task<int> RunAsync(Func<WebApplication> build, HostExitRules rules, TextWriter error)
    {
        ArgumentNullException.ThrowIfNull(build);
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(error);

        WebApplication app;
        try
        {
            app = build();
        }
        catch (Exception ex) when (rules.IsConfigurationError(ex) || ex is InvalidDataException)
        {
            await WriteLineAsync(error, ex.Message);
            return ConfigurationError;
        }
        catch (Exception ex)
        {
            await WriteLineAsync(error, Describe(ex));
            return Failure;
        }

        var result = Failure;
        var completed = false;
        try
        {
            await using (app)
            {
                result = await RunAsync(app, rules, error);
                completed = true;
            }
        }
        catch (Exception ex) when (completed)
        {
            // Servis yöneticisi kararı asıl nedene göre verir: dispose hatası yapılandırma (2) ya da bağlama (3) sonucunu
            // ezmez. Temiz durmuş süreç temiz kapanmadığı için 1'dir. İstisnanın mesajı yazılmaz; ayrıntı logdadır.
            await WriteLineAsync(error, DisposeFailedMessage(ex));
            return result == Success ? Failure : result;
        }
        catch (Exception ex)
        {
            // Çalıştırmadan taşan istisna beklenmez (yukarıdaki RunAsync eşler); yine de süreçten taşmaz.
            await WriteLineAsync(error, Describe(ex));
            return Failure;
        }

        return result;
    }

    /// <summary>Dispose hatasının stderr iletisi: sabit metin ve istisnanın türü.</summary>
    internal static string DisposeFailedMessage(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        return "A service failed while being disposed (" + exception.GetType().FullName + ").";
    }

    /// <summary>
    /// Kurulmuş uygulamayı başlatır ve durana dek bekler; sonucu çıkış koduna eşler. <c>RunAsync</c> kullanılmaz: o
    /// uygulamayı dispose ederdi ve hatalı barındırılan servis dispose'dan önce denetlenmelidir. Uygulamayı dispose
    /// etmez; dispose çağıranındır.
    /// </summary>
    internal static async Task<int> RunAsync(WebApplication app, HostExitRules rules, TextWriter error)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(error);

        var started = false;
        try
        {
            await app.StartAsync(CancellationToken.None);
            started = true;
            RegisterServiceExitCode(app, rules);
            await app.WaitForShutdownAsync();
        }
        catch (Exception ex) when (rules.IsConfigurationError(ex))
        {
            await WriteLineAsync(error, ex.Message);
            return ConfigurationError;
        }
        catch (OperationCanceledException) when (!started && app.Lifetime.ApplicationStopping.IsCancellationRequested)
        {
            // Başlatma sırasında gelen durdurma isteği (SIGTERM) normal durmadır. Durdurmayı hatayla biten bir
            // barındırılan servis istediyse (başlatmadaki iptal onun sonucudur) sonuç yine 1'dir.
            return await FaultedServiceResultAsync(app, rules, error);
        }
        catch (Exception ex) when (!started && IsBindFailure(ex))
        {
            // Bağlama hatası yalnız başlatmada anlamlıdır; durmada aynı türden bir istisna barındırılan servisin
            // hatasıdır ve 1'dir.
            await WriteLineAsync(error, ex.Message);
            return BindFailure;
        }
        catch (Exception ex)
        {
            await WriteLineAsync(error, Describe(ex));
            return Failure;
        }

        return await FaultedServiceResultAsync(app, rules, error);
    }

    /// <summary>
    /// İstisna zincirinde (<see cref="Exception.InnerException"/> ve <see cref="AggregateException.InnerExceptions"/>;
    /// en dıştakinin altında en çok 16 düzey) bir dinleyici bağlama hatası var mı: Kestrel'in
    /// <see cref="AddressInUseException"/>'ı ya da kodu <see cref="SocketError.AddressAlreadyInUse"/>,
    /// <see cref="SocketError.AccessDenied"/> (Linux'ta 1024 altı port) veya <see cref="SocketError.AddressNotAvailable"/>
    /// olan bir <see cref="SocketException"/>.
    /// </summary>
    internal static bool IsBindFailure(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        return IsBindFailure(exception, 0);
    }

    /// <summary>
    /// Barındırılan servisler arasında yürütme görevi hatayla bitmiş bir <see cref="BackgroundService"/> var mı.
    /// Çerçeve böyle bir servisi loglar ve uygulamayı durdurur, ama hatayı her zaman durmadan taşımaz; sonuç buradan
    /// okunur. Uygulama dispose edilmeden önce çağrılmalıdır.
    /// </summary>
    internal static bool HasFaultedBackgroundService(IServiceProvider services)
    {
        ArgumentNullException.ThrowIfNull(services);
        foreach (var service in services.GetServices<IHostedService>())
        {
            if (service is BackgroundService { ExecuteTask.IsFaulted: true })
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsBindFailure(Exception exception, int depth)
    {
        if (exception is AddressInUseException
            || exception is SocketException
            {
                SocketErrorCode: SocketError.AddressAlreadyInUse or SocketError.AccessDenied
                    or SocketError.AddressNotAvailable,
            })
        {
            return true;
        }

        if (depth >= MaxBindFailureDepth)
        {
            return false;
        }

        if (exception is AggregateException aggregate)
        {
            foreach (var inner in aggregate.InnerExceptions)
            {
                if (IsBindFailure(inner, depth + 1))
                {
                    return true;
                }
            }

            return false;
        }

        return exception.InnerException is { } innerException && IsBindFailure(innerException, depth + 1);
    }

    private static bool IsVersionOption(string? arg) =>
        string.Equals(arg, VersionOption, StringComparison.OrdinalIgnoreCase);

    // Windows Hizmeti olarak başlatılan süreçte SCM'nin göreceği kod (K-011 notu): yalnız hizmet yaşam döngüsü kayıtlıysa
    // (ServiceHosting.Configure). Kayıt başlatmadan sonradır; geri çağrı yaşam döngüsünün STOPPED bildiriminden önce
    // çalışır (ServiceHosting.RegisterExitCode).
    private static void RegisterServiceExitCode(WebApplication app, HostExitRules rules)
    {
        if (OperatingSystem.IsWindows() && app.Services.GetService<IHostLifetime>() is WindowsServiceLifetime service)
        {
            RegisterServiceExitCode(app, rules, service);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void RegisterServiceExitCode(WebApplication app, HostExitRules rules, WindowsServiceLifetime service) =>
        ServiceHosting.RegisterExitCode(app.Lifetime, code => service.ExitCode = code,
            () => rules.HasFaultedService(app.Services));

    private static async Task<int> FaultedServiceResultAsync(WebApplication app, HostExitRules rules, TextWriter error)
    {
        if (!rules.HasFaultedService(app.Services))
        {
            return Success;
        }

        await WriteLineAsync(error, FaultedServiceMessage);
        return Failure;
    }

    // Yığın izi yazılmaz: servis yöneticisi günlüğünde okunacak tek satır yeterlidir, ayrıntı logdadır.
    private static string Describe(Exception exception) => exception.GetType().FullName + ": " + exception.Message;

    // Her yazım tek satırdır: çok satırlı bir mesaj journald'da ayrı kayıtlara bölünürdü.
    private static Task WriteLineAsync(TextWriter error, string text) => error.WriteLineAsync(text.ReplaceLineEndings(" "));
}

/// <summary>
/// Çıkış kodu eşlemesinin role bağlı parçaları: hangi istisna yapılandırma hatasıdır (2) ve durmuş uygulamada hatayla
/// biten bir barındırılan servis var mı (1).
/// </summary>
internal sealed record HostExitRules(Func<Exception, bool> IsConfigurationError,
    Func<IServiceProvider, bool> HasFaultedService);
