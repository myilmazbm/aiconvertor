using AiConvertor.ControlPlane.Hosting;

namespace AiConvertor.ControlPlane.Access;

/// <summary>
/// Yönetici parolasının PBKDF2 ayarları (docs/yonetim-api.md "Erişim"). Yapılandırmadan okunmaz; yalnız DI'a kaydedilen
/// örnekle değiştirilir (testler hızlı hash için). Başlatıcının ilk adımında, veri dizini oluşturulmadan denetlenir.
/// </summary>
public sealed class PasswordHashingOptions
{
    internal const int MinIterations = 1_000;

    /// <summary>Yeni hash'lerin PBKDF2-SHA256 iterasyon sayısı; en az 1 000.</summary>
    public int Iterations { get; init; } = 600_000;

    /// <summary>
    /// Süreç genelinde genel yuvalarda aynı anda çalışabilecek parola doğrulaması ya da hash'i; en az 1. Kapı bunlara ek
    /// olarak tek bir ayrılmış yuvayı <c>loopback</c> istemci anahtarına ayırır; o yuvayı yalnız giriş yolu alır, parola
    /// değişikliği almaz (<see cref="LoginGate"/>).
    /// </summary>
    public int MaxConcurrentHashes { get; init; } = Math.Max(1, Environment.ProcessorCount / 2);

    /// <exception cref="ControlPlaneConfigurationException">Ayar izinli aralıkta değil.</exception>
    internal void Validate()
    {
        if (Iterations < MinIterations)
        {
            throw new ControlPlaneConfigurationException("PasswordHashingOptions.Iterations must be at least 1000.");
        }

        if (MaxConcurrentHashes < 1)
        {
            throw new ControlPlaneConfigurationException("PasswordHashingOptions.MaxConcurrentHashes must be at least 1.");
        }
    }
}
