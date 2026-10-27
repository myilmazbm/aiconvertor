namespace AiConvertor.Host.Hosting;

/// <summary>
/// Barındırma ortamı rolden bağımsız olarak geçersiz (ör. yalnız harf büyüklüğüyle ayrışan ortam değişkenleri). Uygulama
/// kurulurken fırlatılır; süreç mesajı stderr'e yazar ve yapılandırma hatası olarak 2 koduyla çıkar. Mesaj sabit bir
/// kalıptan üretilir ve yapılandırma değeri taşımaz.
/// </summary>
internal sealed class HostConfigurationException : Exception
{
    public HostConfigurationException(string message)
        : base(message)
    {
    }
}
