using System.Globalization;
using Microsoft.Extensions.Configuration;

namespace AiConvertor.Gateway.Hosting;

/// <summary>
/// Bağımsız modda snapshot dosyası, isteğe bağlı yerel kimlik kümesi dosyası ve yoklama aralığı (MR-2). Yalnız
/// <c>gateway-standalone</c> rolü okur.
/// </summary>
public sealed class FileSnapshotSourceOptions
{
    internal const string SnapshotPathKey = "Gateway:SnapshotPath";
    internal const string IdentitySetPathKey = "Gateway:IdentitySetPath";
    internal const string PollSecondsKey = "Gateway:SnapshotPollSeconds";

    private const int DefaultPollSeconds = 2;
    private const int MinPollSeconds = 1;
    private const int MaxPollSeconds = 60;

    /// <summary>Snapshot dosyasının mutlak yolu.</summary>
    public required string SnapshotPath { get; init; }

    /// <summary>
    /// Yerel kimlik kümesi dosyasının mutlak yolu (docs/kimlik.md "Bağımsız gateway"); null ise kimlik kümesi kaynağı
    /// kurulmaz ve kimlik politikalı rotalar 503 <c>ERR-501</c> döner.
    /// </summary>
    public string? IdentitySetPath { get; init; }

    /// <summary>Dosyaların yoklanma aralığı; varsayılanı 2 sn.</summary>
    public TimeSpan PollInterval { get; init; } = TimeSpan.FromSeconds(DefaultPollSeconds);

    /// <summary>
    /// <c>Gateway:SnapshotPath</c> (zorunlu), <c>Gateway:IdentitySetPath</c> (isteğe bağlı; snapshot dosyası olamaz) ve
    /// <c>Gateway:SnapshotPollSeconds</c> (1–60 arası tam sayı) anahtarlarını okur. Göreli yollar
    /// <paramref name="contentRootPath"/>'e göre mutlaklaştırılır. Geçersiz değerde
    /// <see cref="GatewayConfigurationException"/> fırlatır.
    /// </summary>
    public static FileSnapshotSourceOptions Load(IConfiguration configuration, string contentRootPath)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentException.ThrowIfNullOrEmpty(contentRootPath);

        var root = Path.GetFullPath(contentRootPath);
        var snapshotValue = configuration[SnapshotPathKey];
        if (string.IsNullOrWhiteSpace(snapshotValue))
        {
            throw new GatewayConfigurationException($"{SnapshotPathKey} is required: the path of the snapshot file.");
        }

        var snapshotPath = FullPath(SnapshotPathKey, snapshotValue, root);

        // Anahtar isteğe bağlıdır; boş değer yok sayılmaz, geçersiz yoldur (fail-closed).
        var identitySetValue = configuration[IdentitySetPathKey];
        var identitySetPath = identitySetValue is null ? null : FullPath(IdentitySetPathKey, identitySetValue, root);

        // Aynı dosya iki kaynakta da okunsaydı her içerik birinde reddedilirdi; yanlış yapılandırma başlatmada durur.
        if (identitySetPath is not null && string.Equals(identitySetPath, snapshotPath,
                OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
        {
            throw new GatewayConfigurationException($"{IdentitySetPathKey} must not be the snapshot file.");
        }

        return new FileSnapshotSourceOptions
        {
            SnapshotPath = snapshotPath,
            IdentitySetPath = identitySetPath,
            PollInterval = ReadPollInterval(configuration),
        };
    }

    /// <summary>
    /// <c>Gateway:IdentitySetPath</c> yalnız <c>gateway-standalone</c> rolünde geçerlidir: Worker'da kimlik kümesini Agent
    /// getirir, <c>control-plane</c> rolü Gateway kurmaz. Anahtar (boş değerle de) verilmişse
    /// <see cref="GatewayConfigurationException"/> fırlatır. Host onu <c>gateway-standalone</c> dışındaki bütün rollerde
    /// (<c>worker</c>, <c>all</c> ve <c>control-plane</c>) çağırır (fail-closed: anahtar sessizce yok sayılmaz).
    /// </summary>
    public static void RejectIdentitySetPath(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        if (configuration[IdentitySetPathKey] is not null)
        {
            throw new GatewayConfigurationException(
                $"{IdentitySetPathKey} is only valid in the gateway-standalone role.");
        }
    }

    private static string FullPath(string key, string value, string contentRootPath)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new GatewayConfigurationException($"{key} is not a valid file path.");
        }

        try
        {
            // Göreli yol çalışma dizinine değil içerik köküne göredir; süreç nereden başlatılırsa başlatılsın aynı dosya
            // okunur.
            return Path.GetFullPath(value, contentRootPath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new GatewayConfigurationException($"{key} is not a valid file path.", ex);
        }
    }

    private static TimeSpan ReadPollInterval(IConfiguration configuration)
    {
        var value = configuration[PollSecondsKey];
        if (value is null)
        {
            return TimeSpan.FromSeconds(DefaultPollSeconds);
        }

        // NumberStyles.None işaret, boşluk ve ayırıcı kabul etmez: "2.5" ya da "-1" sessizce başka bir sayıya dönmez.
        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds)
            || seconds is < MinPollSeconds or > MaxPollSeconds)
        {
            throw new GatewayConfigurationException(
                $"{PollSecondsKey} must be a whole number of seconds from 1 to 60.");
        }

        return TimeSpan.FromSeconds(seconds);
    }
}
