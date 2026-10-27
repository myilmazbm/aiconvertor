using System.Globalization;
using AiConvertor.Core.Errors;
using AiConvertor.Spi.Policies;

namespace AiConvertor.Policies.Authentication;

/// <summary>
/// Hazır kimlik dizini yokken kimlik politikalarının ortak yanıtı: 503 <c>ERR-501</c> ve <c>Retry-After: 1</c>
/// (K-028 (k)). Dizin iki durumda yoktur: kimlik kümesi hiç etkinleşmemiştir ya da etkin kümenin ortamı politikanın
/// derlendiği snapshot'ın ortamı değildir (MR-4; <see cref="IdentitySetActivator.ReadyIndex"/>). İkincisi en çok bağımsız
/// gateway'de görülür: snapshot dosyası ile yerel kimlik kümesi dosyası farklı ortamdadır ya da ortam geçişinde biri
/// ötekinden önce yüklenmiştir. 401 dönülmez: istemci geçerli kimlik bilgisini geçersiz sanmasın. <c>WWW-Authenticate</c>
/// yazılmaz; ortada sorgulanacak bir kimlik bilgisi yoktur.
/// </summary>
internal static class IdentityNotReady
{
    internal const int RetryAfterSeconds = 1;

    /// <summary>Ret sonucu; her erişimde aynı örnektir.</summary>
    internal static PolicyOutcome Outcome { get; } = PolicyOutcome.Reject(GatewayErrors.NotReady,
        [new("Retry-After", RetryAfterSeconds.ToString(CultureInfo.InvariantCulture))]);
}
