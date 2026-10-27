using System.Globalization;
using System.Net;

namespace AiConvertor.Core.Outbound;

/// <summary>
/// Outbound Guard bir bağlantıyı reddettiğinde fırlatılır. <see cref="System.Net.Http.HttpClient"/> bunu
/// <see cref="System.Net.Http.HttpRequestException"/>'ın iç zincirinde taşır. Mesaj URL yolunu ve sorgusunu
/// içermez; sorgudaki bir secret bu yolla loga sızmaz.
/// </summary>
public sealed class OutboundBlockedException : Exception
{
    /// <summary>Engellenen bağlantının hedefi.</summary>
    /// <param name="host">İstekteki host (DNS adı ya da IP literal).</param>
    /// <param name="address">Reddedilen, DNS'ten dönen adres.</param>
    /// <param name="reason">Ret nedeni.</param>
    public OutboundBlockedException(string host, IPAddress address, OutboundBlockReason reason)
        : base(string.Create(CultureInfo.InvariantCulture, $"Outbound connection to {address} blocked ({reason})."))
    {
        Host = host;
        Address = address;
        Reason = reason;
    }

    /// <summary>İstekteki host (DNS adı ya da IP literal).</summary>
    public string Host { get; }

    /// <summary>Reddedilen adres; gömülü IPv4 indirgenmeden, DNS'ten döndüğü biçimdedir.</summary>
    public IPAddress Address { get; }

    /// <summary>Ret nedeni.</summary>
    public OutboundBlockReason Reason { get; }
}
