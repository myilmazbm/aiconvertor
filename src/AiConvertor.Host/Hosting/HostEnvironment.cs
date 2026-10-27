using System.Collections;
using Microsoft.Extensions.Logging.Console;

namespace AiConvertor.Host.Hosting;

/// <summary>
/// Rolden bağımsız barındırma kuralları (systemd'ye hazırlık, MR-9): içerik kökü, yapılandırma yeniden yüklemesinin
/// kapatılması, konsol logu (journald biçimi, dolu kuyrukta düşürme) ve aynı anahtara giden ortam değişkenlerinin reddi.
/// Rol tiplerine ve Agent'a başvurmaz. İlk ince host geldiğinde bu dosya grubu Agent'sız <c>AiConvertor.Hosting</c>
/// projesine taşınır ve bütün host'larca paylaşılır; K-011 çıkış kodları her host'ta aynıdır (docs/mimari.md §5, M5c
/// kabulü karar 3).
/// </summary>
internal static class HostEnvironment
{
    /// <summary>
    /// Çerçevenin içerik kökü anahtarı (<c>--contentRoot</c>, <c>DOTNET_CONTENTROOT</c>, <c>ASPNETCORE_CONTENTROOT</c>).
    /// </summary>
    internal const string ContentRootKey = "contentRoot";

    /// <summary>Uygulama yapılandırma dosyalarının yeniden yüklemesini kapatan çerçeve argümanı.</summary>
    internal const string NoReloadArg = "--hostBuilder:" + ReloadKey + "=false";

    /// <summary><see cref="EnsureNoReload"/>'ın reddi; yeniden yükleme açıkken yapılandırma değişikliği uygulanırdı.</summary>
    internal const string ReloadEnabledMessage =
        "Configuration files would be reloaded on change (hostBuilder:" + ReloadKey + " is true); remove the setting: "
        + "configuration changes require a restart.";

    private const string ReloadKey = "reloadConfigOnChange";
    private const string StderrLink = "/proc/self/fd/2";

    // Çerçevenin ortam değişkeni kaynakları: öneksiz (uygulama yapılandırması) ile ASPNETCORE_ ve DOTNET_ (barındırma
    // yapılandırması). Önekler sağlayıcıdaki gibi büyük/küçük harf duyarsız eşleşir ve atılır.
    private static readonly string?[] EnvironmentPrefixes = [null, "ASPNETCORE_", "DOTNET_"];

    // Adlar sağlayıcının "__" → ":" normalleştirmesinden sonra karşılaştırılır.
    private static readonly string[] ScopedSectionPrefixes =
        ["AiConvertor:", "ControlPlane:", "Agent:", "Gateway:", "Kestrel:", "Logging:"];

    private static readonly string[] ScopedNames = ["AllowedHosts", "ForwardedHeaders_Enabled"];

    // Önekli kaynaklar barındırma yapılandırmasıdır: çerçevenin barındırma anahtarları (ör. DOTNET_ENVIRONMENT) da
    // denetlenir. Öneksiz kaynakta bu adlar uygulama yapılandırmasıdır ve barındırmayı etkilemez.
    private static readonly string[] HostingKeys =
    [
        HostDefaults.ApplicationKey, HostDefaults.EnvironmentKey, HostDefaults.ContentRootKey,
        WebHostDefaults.StartupAssemblyKey, WebHostDefaults.HostingStartupAssembliesKey,
        WebHostDefaults.HostingStartupExcludeAssembliesKey, WebHostDefaults.DetailedErrorsKey, WebHostDefaults.WebRootKey,
        WebHostDefaults.CaptureStartupErrorsKey, WebHostDefaults.ServerUrlsKey, WebHostDefaults.HttpPortsKey,
        WebHostDefaults.HttpsPortsKey, WebHostDefaults.PreferHostingUrlsKey, WebHostDefaults.PreventHostingStartupKey,
        WebHostDefaults.SuppressStatusMessagesKey, WebHostDefaults.ShutdownTimeoutKey, WebHostDefaults.StaticWebAssetsKey,
        "hostBuilder:" + ReloadKey,
    ];

    /// <summary>
    /// Çerçeveye verilecek içerik kökü; null ise çerçeve varsayılanı (çalışma dizini) kullanılır. systemd hizmeti
    /// <c>WorkingDirectory=</c> verilmezse <c>/</c>'da başlar: o zaman appsettings.json okunmaz ve göreli <c>data</c>
    /// <c>/data</c>'ya çözülürdü. Bu yüzden Unix'te çalışma dizini <c>/</c> iken ve içerik kökü açıkça verilmemişken
    /// ikili dizini döner. Windows'un System32 düşüşünü çerçeve zaten yapar.
    /// </summary>
    internal static string? ResolveContentRoot(bool isWindows, string currentDirectory, string baseDirectory,
        string? configuredContentRoot) =>
        !isWindows && string.Equals(currentDirectory, "/", StringComparison.Ordinal)
            && string.IsNullOrEmpty(configuredContentRoot)
            ? baseDirectory
            : null;

    /// <summary>
    /// Açıkça verilmiş içerik kökü: çerçevenin okuduğu kaynaklardan (<c>DOTNET_</c> ve <c>ASPNETCORE_</c> önekli ortam
    /// değişkenleri, komut satırı) aynı öncelikle okunur.
    /// </summary>
    internal static string? ConfiguredContentRoot(string[] args) =>
        new ConfigurationBuilder()
            .AddEnvironmentVariables("DOTNET_")
            .AddEnvironmentVariables("ASPNETCORE_")
            .AddCommandLine(args)
            .Build()[ContentRootKey];

    /// <summary>
    /// Çerçeveye giden argümanlar: başa yeniden yüklemeyi kapatan argüman eklenir. Açık kalsaydı çalışma anında yazılan
    /// bir <c>Kestrel:Endpoints</c> başlangıç denetimini atlatıp dinleyici açabilirdi (MR-15). Argüman baştadır: komut
    /// satırı sağlayıcısı değersiz bir anahtara sonraki argümanı değer olarak verir; sonda olsaydı kullanıcının sondaki
    /// değersiz anahtarı (<c>--ad</c>, <c>/ad</c>) onu tüketir ve çerçeve varsayılanı (açık) geçerli kalırdı. Kullanıcının
    /// sonraki <c>=true</c>'su kazanır; sonucu <see cref="EnsureNoReload"/> denetler ve başlatmayı reddeder.
    /// </summary>
    internal static string[] HostArgs(string[] args) => [NoReloadArg, .. args];

    /// <summary>
    /// Yeniden yüklenen bir yapılandırma dosyası kaynağı varsa başlatmayı reddeder (fail-closed; çıkış kodu 2). Denetim
    /// argümanları yeniden ayrıştırmaz, çerçevenin kurduğu kaynaklara bakar: ayarın hangi kaynaktan geldiği önemli
    /// değildir. Mesaj sabittir ve yapılandırma değeri taşımaz.
    /// </summary>
    /// <exception cref="HostConfigurationException">Bir yapılandırma dosyası değişince yeniden yüklenecek.</exception>
    internal static void EnsureNoReload(IConfigurationBuilder configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        if (ReloadsConfigurationOnChange(configuration))
        {
            throw new HostConfigurationException(ReloadEnabledMessage);
        }
    }

    /// <summary>Yeniden yüklenen bir yapılandırma dosyası kaynağı var mı (<see cref="EnsureNoReload"/>'ın ölçütü).</summary>
    internal static bool ReloadsConfigurationOnChange(IConfigurationBuilder configuration) =>
        configuration.Sources.OfType<FileConfigurationSource>().Any(source => source.ReloadOnChange);

    /// <summary>
    /// Aynı kaynaktaki birden çok ortam değişkeni aynı yapılandırma anahtarını veriyorsa başlatmayı reddeder
    /// (fail-closed). Linux'ta adlar harfe duyarlıdır ve birlikte bulunabilir; sağlayıcı adlardaki <c>__</c>'yu <c>:</c>
    /// yapar ve anahtarları büyük/küçük harf duyarsız birleştirir. Kazananı ortam sözlüğünün süreç başına rastgele sırası
    /// belirlerdi. Bu yüzden adlar önek atıldıktan ve <c>__</c> → <c>:</c> normalleştirmesinden sonra harf duyarsız
    /// gruplanır (ör. <c>AiConvertor:Role</c> ile <c>AICONVERTOR__ROLE</c>). Kaynaklar (öneksiz, <c>ASPNETCORE_</c>,
    /// <c>DOTNET_</c>) ayrı değerlendirilir: aralarındaki öncelik sabittir. Bir appsettings anahtarını ezen tek bir ortam
    /// değişkeni standart katmanlamadır ve reddedilmez.
    /// <para>
    /// Denetlenen adlar (normalleştirilmiş): ürünün ve çerçevenin bölümleri (<c>AiConvertor:</c>, <c>ControlPlane:</c>,
    /// <c>Agent:</c>, <c>Gateway:</c>, <c>Kestrel:</c>, <c>Logging:</c>), <c>AllowedHosts</c> ve
    /// <c>ForwardedHeaders_Enabled</c>; önekli kaynaklarda ayrıca çerçevenin barındırma anahtarları (ör.
    /// <c>DOTNET_ENVIRONMENT</c>, <c>ASPNETCORE_URLS</c>). <c>http_proxy</c>/<c>HTTP_PROXY</c> gibi kapsam dışı çiftler
    /// geleneksel olarak birlikte bulunur. Mesaj anahtarı (<see cref="AmbiguousEnvironmentMessage"/>) ve iki ayrışma
    /// biçimini (harf büyüklüğü, <c>__</c> ve <c>:</c> ayırıcısı) yazar, değerleri yazmaz.
    /// </para>
    /// </summary>
    /// <exception cref="HostConfigurationException">Bir kaynakta aynı anahtara giden birden çok ad var.</exception>
    internal static void RejectAmbiguousEnvironment(IDictionary environment)
    {
        ArgumentNullException.ThrowIfNull(environment);

        var names = new List<string>(environment.Count);
        foreach (var key in environment.Keys)
        {
            if (key is string name)
            {
                names.Add(name);
            }
        }

        foreach (var prefix in EnvironmentPrefixes)
        {
            if (FindAmbiguousKey(names, prefix) is { } ambiguous)
            {
                throw new HostConfigurationException(AmbiguousEnvironmentMessage(ambiguous));
            }
        }
    }

    /// <summary>
    /// <see cref="RejectAmbiguousEnvironment"/>'ın reddi: <paramref name="key"/> normalleştirilmiş anahtardır. İleti
    /// normalleştirmeyi de anar: ayırıcısı farklı adlar (<c>Gateway__X</c>, <c>Gateway:X</c>) yalnız harfle değil,
    /// <c>__</c>'nun <c>:</c> okunmasıyla da aynı anahtara gider (T-M6c-11 önerisi).
    /// </summary>
    internal static string AmbiguousEnvironmentMessage(string key) =>
        "Environment variables that differ only in letter case or in the key separator ('__' is read as ':') set the "
        + "same configuration key '" + key + "'; keep only one of them.";

    /// <summary>
    /// Konsol log sağlayıcısını ayarlar. <paramref name="systemd"/> ise biçimlendirici journald biçimidir
    /// (<see cref="UseSystemdConsole"/>). Her durumda kuyruk dolunca yeni satır düşer
    /// (<see cref="ConsoleLoggerQueueFullMode.DropWrite"/>; M1 G-9): yavaş bir konsol ya da journald, log yazan istek iş
    /// parçacığını bekletmez. Kural <c>PostConfigure</c> ile kaydedilir (T-M7-12 (4)): bütün <c>Configure</c>
    /// kayıtlarından sonra çalışır. Bu yüzden kayıt sırası önemli değildir; yapılandırmadaki <c>QueueFullMode</c> ve
    /// sonradan eklenen bir konsol ayarı (ör. <c>AddConsole(o =&gt; …)</c>) onu değiştirmez. Kuyruk uzunluğu
    /// (<c>MaxQueueLength</c>) çerçeve varsayılanıdır.
    /// </summary>
    internal static void ConfigureConsole(ILoggingBuilder logging, bool systemd)
    {
        ArgumentNullException.ThrowIfNull(logging);
        if (systemd)
        {
            logging.AddSystemdConsole();
        }

        logging.Services.PostConfigure<ConsoleLoggerOptions>(
            options => options.QueueFullMode = ConsoleLoggerQueueFullMode.DropWrite);
    }

    /// <summary>
    /// Konsol logu journald biçimiyle (düzey öneki <c>&lt;n&gt;</c>) yazılsın mı: Unix'te, <c>JOURNAL_STREAM</c>
    /// <c>&lt;dev&gt;:&lt;ino&gt;</c> biçimindeyken ve stderr'in bağlantı hedefi (<c>socket:[ino]</c>, <c>pipe:[ino]</c>)
    /// aynı inode'u gösterirken. <c>JOURNAL_STREAM</c> alt süreçlere miras kalabildiği için systemd, stderr'in
    /// değişkenle karşılaştırılmasını önerir. Aygıt numarası yerel çağrısız okunamadığından yalnız inode karşılaştırılır.
    /// </summary>
    internal static bool UseSystemdConsole(bool isWindows, string? journalStream, string? stderrLinkTarget)
    {
        if (isWindows || journalStream is null || stderrLinkTarget is null)
        {
            return false;
        }

        var separator = journalStream.IndexOf(':', StringComparison.Ordinal);
        if (separator < 0)
        {
            return false;
        }

        var device = journalStream.AsSpan(0, separator);
        var inode = journalStream.AsSpan(separator + 1);
        return IsDecimal(device) && IsDecimal(inode) && TryGetLinkInode(stderrLinkTarget, out var linkInode)
            && linkInode.SequenceEqual(inode);
    }

    /// <summary>
    /// Linux'ta stderr'in bağlantı hedefi (ör. <c>socket:[1234]</c>, <c>/dev/pts/0</c>); okunamazsa ve diğer
    /// platformlarda null.
    /// </summary>
    internal static string? ReadStderrLinkTarget()
    {
        if (!OperatingSystem.IsLinux())
        {
            return null;
        }

        try
        {
            return new FileInfo(StderrLink).LinkTarget;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    // Bir kaynakta aynı anahtara giden birden çok adın oluşturduğu gruplardan, Ordinal sırada en küçük ilk anahtarı
    // taşıyanın ilk anahtarı (önek atılmış, "__" → ":"); grup yoksa null. Önek harfle ayrışan iki ad (DOTNET_X, dotnet_X)
    // da aynı anahtarı verir ve gruptur. En küçüğün seçilmesi mesajı ortam sözlüğünün sırasından bağımsız kılar.
    private static string? FindAmbiguousKey(List<string> names, string? prefix)
    {
        var groups = new Dictionary<string, (string First, int Count)>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in names)
        {
            if (prefix is not null && !name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            // Sağlayıcının normalleştirmesiyle aynıdır (soldan sağa, örtüşmeden).
            var key = (prefix is null ? name : name[prefix.Length..]).Replace("__", ":", StringComparison.Ordinal);
            if (!IsScoped(key, hosting: prefix is not null))
            {
                continue;
            }

            groups[key] = groups.TryGetValue(key, out var group)
                ? (string.CompareOrdinal(key, group.First) < 0 ? key : group.First, group.Count + 1)
                : (key, 1);
        }

        string? ambiguous = null;
        foreach (var (first, count) in groups.Values)
        {
            if (count > 1 && (ambiguous is null || string.CompareOrdinal(first, ambiguous) < 0))
            {
                ambiguous = first;
            }
        }

        return ambiguous;
    }

    private static bool IsScoped(string key, bool hosting)
    {
        foreach (var section in ScopedSectionPrefixes)
        {
            if (key.StartsWith(section, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return Contains(ScopedNames, key) || (hosting && Contains(HostingKeys, key));
    }

    private static bool Contains(string[] keys, string key)
    {
        foreach (var candidate in keys)
        {
            if (string.Equals(key, candidate, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    // Biçim: ^[a-z]+:\[(\d+)\]$ (ASCII rakam).
    private static bool TryGetLinkInode(string target, out ReadOnlySpan<char> inode)
    {
        inode = default;
        var open = target.IndexOf(":[", StringComparison.Ordinal);
        if (open <= 0 || !target.EndsWith(']'))
        {
            return false;
        }

        foreach (var c in target.AsSpan(0, open))
        {
            if (c is < 'a' or > 'z')
            {
                return false;
            }
        }

        var digits = target.AsSpan(open + 2, target.Length - open - 3);
        if (!IsDecimal(digits))
        {
            return false;
        }

        inode = digits;
        return true;
    }

    private static bool IsDecimal(ReadOnlySpan<char> value)
    {
        if (value.IsEmpty)
        {
            return false;
        }

        foreach (var c in value)
        {
            if (!char.IsAsciiDigit(c))
            {
                return false;
            }
        }

        return true;
    }
}
