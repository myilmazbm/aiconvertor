using AiConvertor.Spi.Policies;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Policies.Authentication;

/// <summary>
/// İsteğin doğrulanmış tüketicisi; Policies'in iç görünümüdür (docs/politikalar.md "Kimlik politikaları"). Değer SPI'nin
/// istek başına kimliğinde (<see cref="PolicyRequestIdentity"/>, SPI 1.5) tutulur: kimlik politikaları ve eklentiler aynı
/// özelliğe bağlar, sonraki politikalar okur (K-028 (f) notu). Okuma yolu doğrudan
/// <see cref="PolicyRequestIdentity.Get"/>'tir; görünüm her okumada kurulmaz (7M-2).
/// </summary>
/// <param name="ConsumerId">Tüketici id'si.</param>
/// <param name="CredentialId">Doğrulayan kimlik bilgisinin id'si (secret değildir).</param>
/// <param name="Method">Yöntem: <c>api_key</c>, <c>basic</c>, <c>jwt</c> ya da <c>introspection</c>.</param>
internal sealed record AuthenticatedConsumer(string ConsumerId, string CredentialId, string Method)
{
    /// <summary>
    /// Tüketiciyi isteğe bağlar ve true döner (<see cref="PolicyRequestIdentity.TryBindConsumer"/>). İstekte başka bir
    /// tüketici bağlıysa (bir eklenti bağlamış olabilir) false döner ve özellik değişmez; aynı tüketici bağlıysa ilk bağlama
    /// korunur: aynı rotadaki kimlik politikaları VE ile uygulanır. Değerler istek kimliği dilbilgisine uyar (yerleşik
    /// politikaların kaynakları bunu garanti eder).
    /// </summary>
    internal static bool TrySet(HttpContext context, string consumerId, string credentialId, string method) =>
        PolicyRequestIdentity.TryBindConsumer(context, consumerId, credentialId, method);
}
