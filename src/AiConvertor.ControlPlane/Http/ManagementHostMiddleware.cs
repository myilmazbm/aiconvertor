using System.Collections.Frozen;
using System.Net;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.ControlPlane.Hosting;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.ControlPlane.Http;

/// <summary>
/// Routing'den önceki hat adımı: <c>Host</c> başlığının adı izinli kümede değilse istek 400 ERR-601 alır ve hiçbir uca
/// ulaşmaz (docs/yonetim-api.md "Dinleyici"; K-025). Küme: loopback adları, bağlantının yerel IP adresi ve
/// <c>ControlPlane:ManagementHostNames</c>. Dinleyicinin adresi tek başına güven kaynağı değildir (MR-15): tarayıcıdaki bir
/// sayfa kendi alan adını DNS rebinding ile dinleyicinin adresine çevirip anonim girişe aynı origin'den ulaşabilir.
/// Tarayıcı <c>Host</c>'a o alan adını yazdığı için istek burada durur. <c>AllowedHosts</c> kümeyi genişletmez. Ret
/// loglanmaz, böylece anonim trafik log'u şişiremez.
/// </summary>
internal sealed class ManagementHostMiddleware(RequestDelegate next, ControlPlaneOptions options)
{
    private const string Localhost = "localhost";

    private readonly FrozenSet<string> _names = options.ManagementHostNames;

    public Task InvokeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        // Ham başlık okunur: Request.Host "xn--" içeren adı IdnMapping'den geçirir ve geçersiz punycode'da istisna
        // fırlatır (500 ERR-600 ve Error log). Ret gövdesi gelen Host değerini taşımaz; hat devam etmez.
        var host = new HostString(context.Request.Headers.Host.ToString());
        return IsAllowedHost(host, context.Connection.LocalIpAddress, _names)
            ? next(context)
            : ManagementProblems.WriteAsync(context, ManagementErrors.InvalidRequest);
    }

    /// <summary>
    /// Portsuz ad şunlardan biriyse true: (a) <c>localhost</c> ya da köşeli parantezleri atıldıktan sonra loopback olan
    /// bir IP literali (127.0.0.0/8, <c>::1</c>); (b) <paramref name="localAddress"/>'e eşit bir IP literali
    /// (<see cref="ClientAddress.SameHost"/>: IPv4'e eşlenmiş biçim çözülerek; tarayıcı Host'a IPv6 kapsam kimliği yazmaz,
    /// o yok sayılır); (c) <paramref name="names"/>'teki bir ad (ordinal, büyük/küçük harfe duyarsız; sondaki
    /// nokta eşleşmez). Port denetlenmez: DNS rebinding bir alan adı gerektirir ve port 0 ile açılan dinleyicinin portu
    /// değişkendir. Boş ya da eksik Host false'tur (fail-closed). <paramref name="host"/> ham başlıkla kurulmalıdır;
    /// <see cref="HostString.FromUriComponent(string)"/> IDN çözer.
    /// </summary>
    internal static bool IsAllowedHost(HostString host, IPAddress? localAddress, FrozenSet<string> names)
    {
        ArgumentNullException.ThrowIfNull(names);
        if (!host.HasValue)
        {
            return false;
        }

        var name = host.Host;
        if (string.Equals(name, Localhost, StringComparison.OrdinalIgnoreCase) || names.Contains(name))
        {
            return true;
        }

        var literal = name.AsSpan();
        if (literal.Length >= 2 && literal[0] == '[' && literal[^1] == ']')
        {
            literal = literal[1..^1];
        }

        return IPAddress.TryParse(literal, out var address)
            && (IPAddress.IsLoopback(address) || ClientAddress.SameHost(address, localAddress));
    }
}
