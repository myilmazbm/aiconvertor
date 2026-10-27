namespace AiConvertor.ControlPlane.Hosting;

/// <summary>
/// Kontrol düzleminin yapılandırması ya da başlangıç durumu geçersiz (fail-closed). Yapılandırma hataları
/// <see cref="ControlPlaneHostingExtensions.AddControlPlane"/> içinde, uygulama kurulmadan; veri dizini, master key ve
/// depo hataları başlatmada (<c>StartAsync</c>) fırlatılır. Mesaj nedeni ve ilgili yapılandırma anahtarını anar;
/// yapılandırılan değeri, anahtar baytlarını ya da dosya içeriğini içermez.
/// </summary>
public sealed class ControlPlaneConfigurationException : Exception
{
    internal ControlPlaneConfigurationException(string message)
        : base(message)
    {
    }

    internal ControlPlaneConfigurationException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
