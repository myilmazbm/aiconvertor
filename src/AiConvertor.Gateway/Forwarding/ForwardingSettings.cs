using System.Net;
using AiConvertor.Core.Configuration;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// Ortamın istemci bilgisi ayarları (FR-4.7): güvenilir proxy'ler, gerçek istemci IP'sinin okunduğu başlık ve gelen
/// host değerinin backend'e taşınabileceği izinli host listesi. Snapshot derlenirken bir kez kurulur ve değişmez.
/// </summary>
internal sealed class ForwardingSettings
{
    private readonly string[] _trustedHosts;

    public ForwardingSettings(IReadOnlyList<IPNetwork> trustedProxies, ForwardedHeaderMode mode,
        IReadOnlyList<string> trustedHosts)
    {
        ArgumentNullException.ThrowIfNull(trustedProxies);
        ArgumentNullException.ThrowIfNull(trustedHosts);
        TrustedProxies = trustedProxies;
        Mode = mode;
        _trustedHosts = [.. trustedHosts];
    }

    /// <summary>Güvenilir proxy'siz M1 varsayılanı: başlıklar okunmaz, istemci peer'dir.</summary>
    public static ForwardingSettings Empty { get; } = FromTrustedProxies([]);

    public IReadOnlyList<IPNetwork> TrustedProxies { get; }

    public ForwardedHeaderMode Mode { get; }

    public bool HasTrustedHosts => _trustedHosts.Length > 0;

    /// <summary><c>x_forwarded_for</c> modunda, izinli host listesi boş ayarlar (M1 davranışı).</summary>
    public static ForwardingSettings FromTrustedProxies(IReadOnlyList<IPNetwork> trustedProxies) =>
        new(trustedProxies, ForwardedHeaderMode.XForwardedFor, []);

    /// <summary>
    /// <paramref name="host"/> listedeki bir değere büyük/küçük harf duyarsız ve tam olarak eşitse true döner; joker
    /// ya da port eşdeğerliği yoktur.
    /// </summary>
    public bool IsTrustedHost(ReadOnlySpan<char> host)
    {
        foreach (var candidate in _trustedHosts)
        {
            if (host.Equals(candidate, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
