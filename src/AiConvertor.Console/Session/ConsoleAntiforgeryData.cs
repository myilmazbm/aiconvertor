using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace AiConvertor.Console.Session;

/// <summary>
/// Konsol formlarının antiforgery ek verisi (T-M9e-05 Karar 1; G-2): form belirteci üretildiği oturuma bağlanır. Ek veri
/// oturumun <see cref="SessionTicket.TokenId"/> değerinin SHA-256 özetinin dolgusuz base64url metnidir; oturumsuz
/// istekte boş dizedir. Kardeş alt alandan yerleştirilen antiforgery çereziyle başka oturumun form belirteci geçmez.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>Oturum isteğin kapsamındaki <see cref="ConsoleSession"/>'dan okunur. Doğrulama beklenen değeri aynı yolla
/// hesaplar ve iki değerin UTF-8 baytlarını <see cref="CryptographicOperations.FixedTimeEquals"/> ile karşılaştırır;
/// uzunluğu farklı değer eşleşmez. Ret çerçevenin antiforgery reddidir: 400 konsol hata sayfası, <c>/v1</c> çağrılmaz.</item>
/// <item>Değer günlüğe, hata iletisine ve <see cref="object.ToString"/> çıktısına yazılmaz: sınıf günlükçü almaz ve durum
/// tutmaz.</item>
/// <item>Kalan risk: kardeş alt alan <c>aic_console</c> oturum çerezinin de üzerine yazabilir (giriş CSRF'i).
/// <c>__Host-</c> öneki <c>Path=/</c> ister; konsol çerezleri <c>/console</c> yolundadır (docs/konsol.md "Oturum").</item>
/// </list>
/// </remarks>
internal sealed class ConsoleAntiforgeryData : IAntiforgeryAdditionalDataProvider
{
    /// <summary>İsteğin oturumuna bağlı ek veri; oturum yoksa boş dize.</summary>
    public string GetAdditionalData(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return Expected(context);
    }

    /// <summary>Belirtecin ek verisi isteğin oturumunun değerine eşitse true; karşılaştırma sabit zamanlıdır.</summary>
    public bool ValidateAdditionalData(HttpContext context, string additionalData)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (additionalData is null)
        {
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(Expected(context)), Encoding.UTF8.GetBytes(additionalData));
    }

    // Özet, token kimliğinin kendisini form belirtecine koymaz: belirteç Data Protection korumalıdır ama sayfaya yazılır.
    private static string Expected(HttpContext context) =>
        context.RequestServices.GetRequiredService<ConsoleSession>().Current is { } ticket
            ? Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(ticket.TokenId)))
            : string.Empty;
}
