namespace AiConvertor.Core.Outbound;

/// <summary>
/// İsteğin istemci kimliği (<see cref="OutboundHandlerOptions.ClientIdentity"/>) bırakılmışsa oluşur (K-041 (g)). Guard
/// handler'ı isteği DNS sorgusundan ve havuzdan önce durdurur ve bunu <see cref="System.Net.Http.HttpRequestException"/>'ın
/// iç istisnası olarak verir. İleti sabittir; sertifika verisi içermez.
/// </summary>
public sealed class OutboundClientIdentityException : Exception
{
    internal const string ReleasedMessage = "The outbound client identity is no longer available.";

    /// <summary>Sabit iletili istisna.</summary>
    public OutboundClientIdentityException()
        : base(ReleasedMessage)
    {
    }
}
