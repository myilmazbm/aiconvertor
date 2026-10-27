namespace AiConvertor.Gateway.Hosting;

/// <summary>
/// Gateway'in başlangıç yapılandırması geçersiz. Uygulama kurulurken (builder aşamasında) fırlatılır; mesaj ilgili
/// yapılandırma anahtarının tam adını içerir, yapılandırılan değeri içermez.
/// </summary>
public sealed class GatewayConfigurationException : InvalidOperationException
{
    public GatewayConfigurationException(string message)
        : base(message)
    {
    }

    public GatewayConfigurationException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
