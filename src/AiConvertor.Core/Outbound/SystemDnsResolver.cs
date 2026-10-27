using System.Net;

namespace AiConvertor.Core.Outbound;

/// <summary>
/// İşletim sisteminin çözücüsünü kullanır. Uygulama önbellek tutmaz; Linux'ta glibc de tutmaz. Önbellek ancak makinede
/// yerel bir çözücü hizmeti varsa vardır: Linux'ta systemd-resolved ya da nscd, Windows'ta DNS İstemcisi hizmeti.
/// </summary>
public sealed class SystemDnsResolver : IDnsResolver
{
    /// <inheritdoc />
    public ValueTask<IPAddress[]> ResolveAsync(string host, CancellationToken cancellationToken) =>
        new(Dns.GetHostAddressesAsync(host, cancellationToken));
}
