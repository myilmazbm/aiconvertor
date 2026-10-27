using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging.EventLog;

namespace AiConvertor.Host.Hosting;

/// <summary>
/// Windows Hizmeti barındırması (K-038 (f)): hizmet yaşam döngüsü, olay günlüğü sağlayıcısı, hizmetin SCM'ye bildirdiği
/// çıkış kodu (K-011 notu) ve hizmette hata satırının olay günlüğü kopyası. Linux'ta systemd birimi <c>Type=exec</c>'tir
/// ve burada kayıt gerekmez. Rol tiplerine başvurmaz ve ürün adı taşımaz: hizmet adı ve olay kaynağı
/// <see cref="ServiceIdentity"/> ile gelir (9M2-3).
/// </summary>
internal static class ServiceHosting
{
    internal const string EventLogName = "Application";

    /// <summary>Hata satırının olay günlüğündeki olay kimliği (9M-3).</summary>
    internal const int ErrorEventId = 1;

    /// <summary>
    /// Bir olay iletisinin en büyük uzunluğu (karakter); <c>ReportEvent</c> daha uzun iletiyi reddeder. Uzun ileti bu
    /// uzunluğa kırpılır.
    /// </summary>
    internal const int MaxEventMessageLength = 31_839;

    /// <summary>
    /// Süreç Windows Hizmeti olarak mı başlatıldı: yalnız Windows'ta ve üst süreç SCM ise doğrudur.
    /// </summary>
    internal static bool IsWindowsService() => OperatingSystem.IsWindows() && WindowsServiceHelpers.IsWindowsService();

    /// <summary>
    /// Çerçevenin varsayılan olay günlüğü sağlayıcısını kaldırır. <c>WebApplication.CreateBuilder</c> onu Windows'ta her
    /// sürece <c>.NET Runtime</c> kaynağıyla ekler; K-038 (f) ise sağlayıcıyı yalnız hizmet olarak başlatılan sürece
    /// verir. Her builder'a (iki düzlem) uygulanır; hizmette sağlayıcıyı <see cref="Configure"/> ve
    /// <see cref="ConfigureEventLog"/> geri ekler. Çerçevenin sağlayıcıya özgü Warning eşiği filtre kuralıdır ve kalır.
    /// </summary>
    internal static void RemoveDefaultEventLog(ILoggingBuilder logging)
    {
        ArgumentNullException.ThrowIfNull(logging);
        var services = logging.Services;
        for (var i = services.Count - 1; i >= 0; i--)
        {
            if (IsEventLogProvider(services[i]))
            {
                services.RemoveAt(i);
            }
        }
    }

    /// <summary>
    /// Yalnız <paramref name="asService"/> doğruysa ve süreç Windows'taysa hizmet yaşam döngüsünü
    /// (<see cref="WindowsServiceLifetime"/>), hizmet adını ve olay günlüğü sağlayıcısını
    /// <paramref name="identity"/>'nin değerleriyle kaydeder; aksi halde hiçbir şey kaydetmez. <c>AddWindowsService</c>
    /// kullanılmaz: o, kararı süreçten kendisi okur, hizmet dışında kayıt yapmaz ve bu yüzden test edilemez. Yalnız ana
    /// uygulamanın builder'ına uygulanır; <c>all</c> rolünde Worker düzleminin uygulaması hizmet yaşam döngüsü almaz,
    /// yalnız olay günlüğünü alır (<see cref="ConfigureEventLog"/>).
    /// </summary>
    internal static void Configure(WebApplicationBuilder builder, bool asService, ServiceIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(identity);
        if (asService && OperatingSystem.IsWindows())
        {
            ConfigureWindowsService(builder, identity);
        }
    }

    /// <summary>
    /// Yalnız <paramref name="asService"/> doğruysa ve süreç Windows'taysa olay günlüğü sağlayıcısını
    /// <paramref name="identity"/>'nin kaynağıyla kaydeder; hizmet yaşam döngüsünü kaydetmez. <c>all</c> rolünde Worker
    /// düzleminin builder'ı içindir: hizmet sürecinde iki düzlemin logları da olay günlüğüne gider. K-038 (f) Worker
    /// düzleminden yalnız hizmet yaşam döngüsünü ayırır.
    /// </summary>
    internal static void ConfigureEventLog(ILoggingBuilder logging, bool asService, ServiceIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(logging);
        ArgumentNullException.ThrowIfNull(identity);
        if (asService && OperatingSystem.IsWindows())
        {
            AddEventLog(logging, identity);
        }
    }

    /// <summary>
    /// Sürecin hata yazıcısı (9M-3): hizmet olarak çalışan süreçte stderr'i kimse okumaz, kurulum ve başlatma hatası bu
    /// yüzden olay günlüğüne de yazılır. <paramref name="asService"/> doğruysa ve süreç Windows'taysa dönen yazıcı her
    /// satırı önce <paramref name="stderr"/>'e, sonra aynı metni Application olay günlüğüne
    /// (<see cref="ServiceIdentity.EventLogSource"/>, <c>Error</c> türü, <see cref="ErrorEventId"/>) yazar.
    /// Aksi halde <paramref name="stderr"/>'in kendisi döner. Olay yazımı en iyi çabadır: istisnası yutulur, stderr satırı
    /// kalır ve çıkış kodu değişmez.
    /// </summary>
    internal static TextWriter ErrorWriter(TextWriter stderr, bool asService, ServiceIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(stderr);
        ArgumentNullException.ThrowIfNull(identity);
        if (asService && OperatingSystem.IsWindows())
        {
            return ErrorWriter(stderr, asService: true, identity, WriteErrorEvent);
        }

        return stderr;
    }

    /// <summary>
    /// <see cref="ErrorWriter(TextWriter, bool, ServiceIdentity)"/>'ın olay yazımı verilen biçimi; platform denetimi
    /// yapmaz. <paramref name="writeEvent"/> kaynağı ve ileti metnini alır; ileti
    /// <see cref="MaxEventMessageLength"/>'e kırpılmıştır. Boş satır olay üretmez.
    /// </summary>
    internal static TextWriter ErrorWriter(TextWriter stderr, bool asService, ServiceIdentity identity,
        Action<string, string> writeEvent)
    {
        ArgumentNullException.ThrowIfNull(stderr);
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(writeEvent);
        return asService ? new EventLogErrorWriter(stderr, identity.EventLogSource, writeEvent) : stderr;
    }

    /// <summary>
    /// Olay iletisini <see cref="MaxEventMessageLength"/>'e kırpar; sınırda bölünen vekil çifti atılır.
    /// </summary>
    internal static string TruncateEventMessage(string message)
    {
        ArgumentNullException.ThrowIfNull(message);
        if (message.Length <= MaxEventMessageLength)
        {
            return message;
        }

        var length = char.IsHighSurrogate(message[MaxEventMessageLength - 1])
            ? MaxEventMessageLength - 1
            : MaxEventMessageLength;
        return message[..length];
    }

    /// <summary>
    /// Hizmetin çıkış kodunu durmada yazar: <see cref="IHostApplicationLifetime.ApplicationStopping"/> ve
    /// <see cref="IHostApplicationLifetime.ApplicationStopped"/>'a birer geri çağrı kaydeder; ikisi de hatalı barındırılan
    /// servis varsa 1, yoksa 0 yazar. Hizmet yaşam döngüsü STOPPED durumunu <c>ApplicationStopped</c>'ta bildirir. Bu
    /// kayıt başlatmadan sonra yapılır ve iptal geri çağrıları ters sırayla (LIFO) çalışır; bu yüzden kod bildirimden önce
    /// yazılır. <c>ApplicationStopping</c>'teki yazım, kapanış süresi aşılıp hizmet <c>ApplicationStopped</c>'ı
    /// beklemeden durursa geçerli kalır.
    /// </summary>
    internal static void RegisterExitCode(IHostApplicationLifetime lifetime, Action<int> setExitCode,
        Func<bool> hasFaultedService)
    {
        ArgumentNullException.ThrowIfNull(lifetime);
        ArgumentNullException.ThrowIfNull(setExitCode);
        ArgumentNullException.ThrowIfNull(hasFaultedService);

        lifetime.ApplicationStopping.Register(SetExitCode);
        lifetime.ApplicationStopped.Register(SetExitCode);

        void SetExitCode() => setExitCode(hasFaultedService() ? ProgramRunner.Failure : ProgramRunner.Success);
    }

    [SupportedOSPlatform("windows")]
    private static void ConfigureWindowsService(WebApplicationBuilder builder, ServiceIdentity identity)
    {
        // Son kayıt kazanır: çerçevenin konsol yaşam döngüsü kayıtlı kalır ama çözülmez.
        builder.Services.AddSingleton<IHostLifetime, WindowsServiceLifetime>();
        builder.Services.Configure<WindowsServiceLifetimeOptions>(options => options.ServiceName = identity.ServiceName);
        AddEventLog(builder.Logging, identity);
    }

    // Sağlayıcı TryAddEnumerable ile eklenir: kaldırılmamış bir varsayılan varsa da tek sağlayıcı kalır.
    [SupportedOSPlatform("windows")]
    private static void AddEventLog(ILoggingBuilder logging, ServiceIdentity identity) =>
        logging.AddEventLog(settings =>
        {
            settings.SourceName = identity.EventLogSource;
            settings.LogName = EventLogName;
        });

    // Kaynak kayıtlı değilse WriteEntry onu oluşturmayı dener; hizmet hesabının yetkisi yoksa istisna yazıcıda yutulur.
    [SupportedOSPlatform("windows")]
    private static void WriteErrorEvent(string source, string message) =>
        EventLog.WriteEntry(source, message, EventLogEntryType.Error, ErrorEventId);

    // Anahtarlı kayıtta ImplementationType okunamaz (InvalidOperationException); çerçeve sağlayıcıyı anahtarsız ekler.
    private static bool IsEventLogProvider(ServiceDescriptor descriptor) =>
        descriptor.ServiceType == typeof(ILoggerProvider) && !descriptor.IsKeyedService
        && descriptor.ImplementationType == typeof(EventLogLoggerProvider);

    /// <summary>
    /// Her yazımı olduğu gibi stderr'e geçirir ve tamamlanan her satırı olay temsilcisine verir. Satır sonu <c>\n</c>'dir;
    /// öncesindeki <c>\r</c> metne girmez. Satır sonu gelmemiş metin olay üretmez. Tek yazar için tasarlanmıştır; yine de
    /// satır tamponu kilitle korunur.
    /// </summary>
    private sealed class EventLogErrorWriter : TextWriter
    {
        private readonly TextWriter _stderr;
        private readonly string _source;
        private readonly Action<string, string> _writeEvent;
        private readonly Lock _gate = new();
        private readonly StringBuilder _line = new();

        internal EventLogErrorWriter(TextWriter stderr, string source, Action<string, string> writeEvent)
            : base(stderr.FormatProvider)
        {
            _stderr = stderr;
            _source = source;
            _writeEvent = writeEvent;
        }

        public override Encoding Encoding => _stderr.Encoding;

        public override void Write(char value)
        {
            _stderr.Write(value);
            Append([value]);
        }

        public override void Write(char[] buffer, int index, int count)
        {
            _stderr.Write(buffer, index, count);
            Append(buffer.AsSpan(index, count));
        }

        public override void Write(ReadOnlySpan<char> buffer)
        {
            _stderr.Write(buffer);
            Append(buffer);
        }

        public override void Write(string? value)
        {
            _stderr.Write(value);
            Append(value);
        }

        // Satır stderr'e tek yazımla gider (ProgramRunner'ın tek satır kuralı).
        public override void WriteLine(string? value)
        {
            _stderr.WriteLine(value);
            Append(value);
            Append(['\n']);
        }

        public override async Task WriteAsync(string? value)
        {
            await _stderr.WriteAsync(value);
            Append(value);
        }

        public override async Task WriteLineAsync(string? value)
        {
            await _stderr.WriteLineAsync(value);
            Append(value);
            Append(['\n']);
        }

        public override void Flush() => _stderr.Flush();

        public override Task FlushAsync() => _stderr.FlushAsync();

        private void Append(ReadOnlySpan<char> text)
        {
            List<string>? lines = null;
            lock (_gate)
            {
                foreach (var c in text)
                {
                    if (c != '\n')
                    {
                        _line.Append(c);
                        continue;
                    }

                    if (_line.Length > 0 && _line[^1] == '\r')
                    {
                        _line.Length--;
                    }

                    (lines ??= []).Add(_line.ToString());
                    _line.Clear();
                }
            }

            // Olay yazımı kilidin dışındadır: yavaş ya da asılı bir olay günlüğü öteki yazımları bekletmez.
            if (lines is not null)
            {
                foreach (var line in lines)
                {
                    WriteEvent(line);
                }
            }
        }

        private void WriteEvent(string line)
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                return;
            }

            try
            {
                _writeEvent(_source, TruncateEventMessage(line));
            }
            catch (Exception)
            {
                // Olay günlüğü en iyi çabadır: kaynak kayıtsız ya da yetki yoksa satır stderr'de kalır, çıkış kodu değişmez.
            }
        }
    }
}
