using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AiConvertor.ControlPlane.Hosting;

/// <summary>
/// Çerçevenin istek loglarını (<c>Microsoft.AspNetCore.Hosting.Diagnostics</c>: "Request starting/finished") kontrol
/// düzleminin bütün log sağlayıcılarında kapatır (M4 kabulü 4T-7). "Request starting" kaydı <c>Request.Host</c>'u hattan,
/// yani Host denetiminden önce okur; geçersiz punycode adında (ör. <c>xn--a</c>) IDN çözümü istisna fırlatır ve istek
/// 400 ERR-601 yerine hattın dışında düşerdi. Kayıt ayrıca isteğin URL'sini sorgu dizesiyle yazardı (MR-11). Gateway'deki
/// aynı adlı sınıfın kopyasıdır: ControlPlane Gateway'e başvuramaz (docs/mimari.md §2).
/// </summary>
/// <remarks>
/// Sağlayıcıya özgü kural sağlayıcısız kuralı her zaman yendiği için her kayıtlı sağlayıcı tipine ayrıca kural eklenir.
/// PostConfigure yapılandırma kurallarından sonra çalışır; eşit uzunlukta kategoride sonraki kural kazandığı için
/// <c>Logging:LogLevel:Microsoft.AspNetCore</c> ve <c>Logging:&lt;Sağlayıcı&gt;:LogLevel:*</c> bastırmayı ezemez.
/// </remarks>
internal sealed class SuppressFrameworkRequestLogs(IEnumerable<ILoggerProvider> providers)
    : IPostConfigureOptions<LoggerFilterOptions>
{
    internal const string Category = "Microsoft.AspNetCore.Hosting.Diagnostics";

    public void PostConfigure(string? name, LoggerFilterOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        options.Rules.Add(new LoggerFilterRule(null, Category, LogLevel.None, null));
        var providerNames = new HashSet<string>(StringComparer.Ordinal);
        foreach (var provider in providers)
        {
            if (provider.GetType().FullName is { } providerName && providerNames.Add(providerName))
            {
                options.Rules.Add(new LoggerFilterRule(providerName, Category, LogLevel.None, null));
            }
        }
    }
}
