namespace AiConvertor.Core.Outbound;

/// <summary>
/// Outbound Guard'da loopback'i (127.0.0.0/8, ::1) açan DI işaretleyicisi; davranışı yoktur. Yalnız testler
/// enjekte eder ve yapılandırma dosyasından açılamaz (K-012). Diğer daima engelli adresleri açmaz; ortamın izin ve
/// engel listeleri loopback'e yine uygulanır.
/// </summary>
public sealed class LoopbackOutboundExemption
{
    private LoopbackOutboundExemption()
    {
    }

    /// <summary>Tek örnek.</summary>
    public static LoopbackOutboundExemption Instance { get; } = new();
}
