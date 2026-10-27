using AiConvertor.Core.Security;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Spi.Policies;

/// <summary>
/// İsteğin kimliği (SPI 1.5, K-028 (f) ve K-034 (d) notları): doğrulanan tüketici, onu doğrulayan kimlik bilgisi ve yöntem
/// ile proxy key'in <c>client_id</c>'si. <see cref="HttpContext.Features"/>'ta tutulur; kimlik politikaları, proxy-key
/// ve eklenti politikaları bağlar, sonraki politikalar ve Gateway'in trafik logu okur. Secret ve özet taşınmaz.
/// </summary>
/// <remarks>
/// <para>Örnek değişmezdir: her bağlama yeni bir örnek kurar ve öteki alanları kopyalar; bağlama olmayan istekte örnek
/// yoktur. Tüketici bağlaması ve proxy key bağlaması birbirinden bağımsızdır; ikisinde de ilk bağlama korunur.</para>
/// <para>Girdi dilbilgisi (K-036 (c)) bağlamada zorlanır: id'ler 1–512 karakter, her biri 0x20–0x7E; yöntem
/// <c>[a-z0-9_]{1,32}</c>; <c>client_id</c> <c>pk-</c> ve 32 küçük harf hex. Kural dışı değer
/// <see cref="ArgumentException"/>, null <see cref="ArgumentNullException"/> verir; mesajlar sabittir ve değeri içermez.
/// Yerleşik yöntemler <c>api_key</c>, <c>basic</c>, <c>jwt</c> ve <c>introspection</c>'dır.</para>
/// <para>Varsayılan <see cref="object.ToString"/> yalnız tip adını döndürür. Tip iş parçacığı güvenli değildir: istek
/// hattının politikaları sırayla çağrılır.</para>
/// </remarks>
public sealed class PolicyRequestIdentity
{
    private PolicyRequestIdentity(string? consumerId, string? credentialId, string? method, string? proxyKeyClientId)
    {
        ConsumerId = consumerId;
        CredentialId = credentialId;
        Method = method;
        ProxyKeyClientId = proxyKeyClientId;
    }

    /// <summary>Doğrulanan tüketicinin id'si; tüketici bağlanmamışsa null.</summary>
    public string? ConsumerId { get; }

    /// <summary>Tüketiciyi doğrulayan kimlik bilgisinin id'si (secret değildir); tüketici bağlanmamışsa null.</summary>
    public string? CredentialId { get; }

    /// <summary>Kimlik doğrulama yöntemi (ör. <c>api_key</c>); tüketici bağlanmamışsa null.</summary>
    public string? Method { get; }

    /// <summary>Doğrulanan proxy key'in <c>client_id</c>'si; bağlanmamışsa null.</summary>
    public string? ProxyKeyClientId { get; }

    /// <summary>İsteğin kimliği; hiçbir bağlama yoksa null.</summary>
    /// <exception cref="ArgumentNullException"><paramref name="context"/> null.</exception>
    public static PolicyRequestIdentity? Get(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return context.Features.Get<PolicyRequestIdentity>();
    }

    /// <summary>
    /// Tüketiciyi isteğe bağlar. İstekte tüketici yoksa bağlar ve true döner. Aynı tüketici bağlıysa true döner ve ilk
    /// bağlama korunur (kimlik bilgisi ve yöntem değişmez): aynı rotadaki kimlik politikaları VE ile uygulanır. Başka bir
    /// tüketici bağlıysa false döner ve özellik değişmez; çağıran isteği reddetmelidir.
    /// </summary>
    /// <exception cref="ArgumentNullException">Argümanlardan biri null.</exception>
    /// <exception cref="ArgumentException">Id ya da yöntem dilbilgisine uymuyor.</exception>
    public static bool TryBindConsumer(HttpContext context, string consumerId, string credentialId, string method)
    {
        ArgumentNullException.ThrowIfNull(context);
        ThrowIfInvalidId(consumerId, nameof(consumerId));
        ThrowIfInvalidId(credentialId, nameof(credentialId));
        ArgumentNullException.ThrowIfNull(method);
        if (!RequestIdentityRules.IsValidMethod(method))
        {
            throw new ArgumentException("The method must be 1 to 32 characters of a-z, 0-9 or '_'.", nameof(method));
        }

        var current = context.Features.Get<PolicyRequestIdentity>();
        if (current?.ConsumerId is { } bound)
        {
            return string.Equals(bound, consumerId, StringComparison.Ordinal);
        }

        context.Features.Set(new PolicyRequestIdentity(consumerId, credentialId, method, current?.ProxyKeyClientId));
        return true;
    }

    /// <summary>
    /// Proxy key'in <c>client_id</c>'sini isteğe bağlar. Bağlı değer yoksa bağlar ve true döner; aynı değer bağlıysa true,
    /// başka bir değer bağlıysa false döner ve özellik değişmez. Tüketici bağlamasını etkilemez ve ondan etkilenmez.
    /// </summary>
    /// <exception cref="ArgumentNullException">Argümanlardan biri null.</exception>
    /// <exception cref="ArgumentException"><paramref name="clientId"/> <c>pk-</c> ve 32 küçük harf hex değil.</exception>
    public static bool TryBindProxyKey(HttpContext context, string clientId)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(clientId);
        if (!CredentialFormats.IsProxyKeyClientId(clientId))
        {
            // Önekin metni yalnız Core'dadır (CredentialFormats.ProxyKeyClientIdPrefix).
            throw new ArgumentException(
                "The client id must be the proxy key prefix followed by 32 lowercase hexadecimal characters.",
                nameof(clientId));
        }

        var current = context.Features.Get<PolicyRequestIdentity>();
        if (current?.ProxyKeyClientId is { } bound)
        {
            return string.Equals(bound, clientId, StringComparison.Ordinal);
        }

        context.Features.Set(
            new PolicyRequestIdentity(current?.ConsumerId, current?.CredentialId, current?.Method, clientId));
        return true;
    }

    private static void ThrowIfInvalidId(string value, string name)
    {
        ArgumentNullException.ThrowIfNull(value, name);
        if (!RequestIdentityRules.IsValidId(value))
        {
            throw new ArgumentException("The id must be 1 to 512 printable ASCII characters.", name);
        }
    }
}
