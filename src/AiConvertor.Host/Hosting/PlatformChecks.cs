using AiConvertor.Core.Platform;

namespace AiConvertor.Host.Hosting;

/// <summary>
/// Sürecin platform hazırlığı ve denetimleri: Windows'ta TLS anahtar günlüğünün süreç girişindeki hazırlığı (9T3-4) ve
/// .NET ile işletim sisteminin yerel saat ofseti ayrışmasının uyarısı (M5c planı saat dilimi uyarısı). Platform
/// etkileri temsilciyle verilir; testler süreç geneli durumu değiştirmez (pM-4, pM-14). Rol tiplerine başvurmaz.
/// </summary>
internal static partial class PlatformChecks
{
    /// <summary>Saat dilimi uyarısının log kategorisi.</summary>
    internal const string Category = "AiConvertor.Host.PlatformChecks";

    internal const int TimeZoneMismatchEventId = 1;

    /// <summary>
    /// Süreç girişinin hazırlığı; yalnız Windows'ta çalışır, öteki sistemlerde temsilcileri çağırmaz. Önce
    /// <paramref name="removeOrphans"/> sahibi yaşamayan süreçlerin günlüğe yazdığı anahtarları siler, sonra
    /// <paramref name="enableJournal"/> bu sürecin günlüğünü açar; ikisi de <paramref name="journalDirectory"/>'yi alır.
    /// İki temsilcinin istisnası ayrı ayrı yutulur: dizin oluşturulamaz ya da tarama başarısız olursa süreç sürer ve
    /// temizlik başarısız olsa da günlük açılır. Üretimde temsilciler <c>TlsCertificates.RemoveOrphanedKeys</c> ve
    /// <c>TlsCertificates.EnableKeyJournal</c>'dır. Uygulama kurulumu (<c>Build</c>) hazırlık yapmaz.
    /// </summary>
    internal static void PrepareProcess(string journalDirectory, Func<string, int> removeOrphans,
        Action<string> enableJournal)
    {
        ArgumentNullException.ThrowIfNull(journalDirectory);
        ArgumentNullException.ThrowIfNull(removeOrphans);
        ArgumentNullException.ThrowIfNull(enableJournal);
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            removeOrphans(journalDirectory);
        }
        catch (Exception)
        {
            // Temizlik en iyi çabadır: kalan anahtarları sonraki başlangıç yeniden dener.
        }

        try
        {
            enableJournal(journalDirectory);
        }
        catch (Exception)
        {
            // Günlük açılamazsa ürün çalışır; yalnız bu sürecin sızan anahtarı sonradan temizlenemez.
        }
    }

    /// <summary>
    /// <paramref name="check"/>'i <paramref name="utcNow"/> anı için bir kez çağırır; ofsetler ayrışıyorsa
    /// <see cref="Category"/> kategorisinde, olay kimliği <see cref="TimeZoneMismatchEventId"/> ile tek bir Warning yazar.
    /// Null sonuçta log yazmaz. Başlatmayı durdurmaz. Üretimde <paramref name="check"/>
    /// <see cref="TimeZoneConsistency.Check"/>'tir.
    /// </summary>
    internal static void WarnOnTimeZoneMismatch(ILogger logger, Func<DateTimeOffset, TimeZoneMismatch?> check,
        DateTimeOffset utcNow)
    {
        ArgumentNullException.ThrowIfNull(logger);
        ArgumentNullException.ThrowIfNull(check);
        if (check(utcNow) is { } mismatch)
        {
            TimeZoneMismatchWarning(logger, mismatch.DotNetOffset, mismatch.SystemOffset);
        }
    }

    /// <summary>
    /// Saat dilimi denetimini ana uygulamanın <see cref="IHostApplicationLifetime.ApplicationStarted"/>'ına bir kez
    /// bağlar (<see cref="WarnOnTimeZoneMismatch"/>). Denetlenen anı uygulamanın <see cref="TimeProvider"/>'ı verir;
    /// kayıtlı değilse sistem saati verir.
    /// </summary>
    internal static void WarnOnTimeZoneMismatchOnStart(WebApplication app, Func<DateTimeOffset, TimeZoneMismatch?> check)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(check);
        app.Lifetime.ApplicationStarted.Register(() => WarnOnTimeZoneMismatch(
            app.Services.GetRequiredService<ILoggerFactory>().CreateLogger(Category), check,
            (app.Services.GetService<TimeProvider>() ?? TimeProvider.System).GetUtcNow()));
    }

    [LoggerMessage(EventId = TimeZoneMismatchEventId, EventName = "TimeZoneMismatch", Level = LogLevel.Warning,
        Message = "The .NET time zone offset {DotNetOffset} differs from the operating system offset {SystemOffset}. "
            + "Set TZ to an IANA time zone name or leave it unset, then restart.")]
    private static partial void TimeZoneMismatchWarning(ILogger logger, TimeSpan dotNetOffset, TimeSpan systemOffset);
}
