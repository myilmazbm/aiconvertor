using AiConvertor.Core.Outbound;

namespace AiConvertor.Console;

/// <summary>
/// Yönetim konsolunun seçenekleri (K-037 (a), (b)). Konsol kontrol düzleminin uygulamasında, onun DI'ında çalışır;
/// <c>/v1</c>'i yalnız Core'un yerel API kanalıyla çağırır (docs/mimari.md §7 "Yerel API kanalı").
/// </summary>
public sealed class ManagementConsoleOptions
{
    /// <summary>
    /// Yerel API kanalının hedefi: kontrol düzleminin bağlı yönetim dinleyicisi (Host'ta
    /// <c>ControlPlaneRuntimeInfo.LocalManagementTarget</c>). Kullanıcı girdisinden gelmez. İlk <c>/v1</c> çağrısında
    /// bir kez okunur; dinleyici o anda bağlı olmalıdır.
    /// </summary>
    public required Func<IServiceProvider, LocalApiTarget> ApiTarget { get; init; }
}
