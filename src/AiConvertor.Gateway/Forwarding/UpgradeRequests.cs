using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Primitives;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>İsteğin protokol yükseltme durumu (<see cref="UpgradeRequests.Classify"/>).</summary>
internal enum UpgradeRequestKind
{
    /// <summary>Yükseltme istenmiyor; istek sıradan istektir.</summary>
    None,

    /// <summary>Yalnız <c>h2c</c> isteniyor; yükseltme yok sayılabilir (RFC 9110 §7.8).</summary>
    H2c,

    /// <summary>Gateway'in desteklemediği bir yükseltme ya da <c>CONNECT</c>; istek iletilmeden reddedilir.</summary>
    Unsupported,
}

/// <summary>
/// Protokol yükseltme isteklerini tanır ve devre dışı bırakır. Gateway M1'de hiçbir koşulda istemci ile backend
/// arasında ham tünel kurmaz: tünelde rota, başlık temizliği ve politika zinciri çalışmaz (MR-4, MR-12). WebSocket
/// FR-5.4 ile gelir.
/// </summary>
internal static class UpgradeRequests
{
    private const string H2cToken = "h2c";

    /// <summary>İsteğin yükseltme durumunu sınıflandırır; isteği değiştirmez.</summary>
    public static UpgradeRequestKind Classify(HttpContext httpContext)
    {
        ArgumentNullException.ThrowIfNull(httpContext);

        var features = httpContext.Features;

        // CONNECT tünel ister ve YARP onu iletemez (RequestCreation); istek hedef seçilmeden reddedilir. HTTP/2+ extended
        // CONNECT (RFC 8441) de bir tüneldir; M1 dinleyicisi HTTP/1.1 olsa da M6 için kapsanır.
        if (HttpMethods.IsConnect(httpContext.Request.Method)
            || features.Get<IHttpExtendedConnectFeature>()?.IsExtendedConnect == true)
        {
            return UpgradeRequestKind.Unsupported;
        }

        // Kestrel yalnız Connection'da "upgrade" olan gövdesiz isteği yükseltilebilir sayar; gövdeli istekte Upgrade
        // sıradan bir başlıktır ve dönüştürücü onu siler.
        if (features.Get<IHttpUpgradeFeature>()?.IsUpgradableRequest != true)
        {
            return UpgradeRequestKind.None;
        }

        return IsOnlyH2c(httpContext.Request.Headers.Upgrade)
            ? UpgradeRequestKind.H2c
            : UpgradeRequestKind.Unsupported;
    }

    /// <summary>
    /// İsteği yükseltilemez ve gövdesiz işaretler (yalnız <see cref="UpgradeRequestKind.H2c"/> için çağrılır).
    /// </summary>
    public static void Disable(HttpContext httpContext)
    {
        ArgumentNullException.ThrowIfNull(httpContext);

        // Yükseltme özelliği değişmezse YARP isteği yükseltme sayar ve dönüştürücünün sildiği Upgrade/Connection
        // başlıklarını geri ekler. Gövde özelliği değişmezse Kestrel'in yükseltilebilir istek için tuttuğu ham bağlantı
        // akışı gövde sanılır ve backend'e chunked gövde gider.
        var features = httpContext.Features;
        features.Set<IHttpUpgradeFeature>(NonUpgradableRequest.Instance);
        features.Set<IHttpRequestBodyDetectionFeature>(NonUpgradableRequest.Instance);
    }

    // Boş öğeler atlanır; en az bir öğe olmalı ve her öğe h2c olmalıdır. Satırlar span üzerinde ayrıştırılır.
    private static bool IsOnlyH2c(StringValues values)
    {
        var found = false;
        foreach (var line in values)
        {
            var rest = line.AsSpan();
            while (!rest.IsEmpty)
            {
                var comma = rest.IndexOf(',');
                var item = (comma < 0 ? rest : rest[..comma]).Trim(" \t");
                rest = comma < 0 ? default : rest[(comma + 1)..];
                if (item.IsEmpty)
                {
                    continue;
                }

                if (!item.Equals(H2cToken, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }

                found = true;
            }
        }

        return found;
    }

    // Durumsuzdur; tek örnek tüm isteklerde paylaşılır.
    private sealed class NonUpgradableRequest : IHttpUpgradeFeature, IHttpRequestBodyDetectionFeature
    {
        public static readonly NonUpgradableRequest Instance = new();

        public bool IsUpgradableRequest => false;

        public bool CanHaveBody => false;

        // Backend 101 dönerse YARP istemci bağlantısını yükseltmeyi dener; bu hata onu 502'ye çevirir.
        public Task<Stream> UpgradeAsync() =>
            throw new InvalidOperationException("Protocol upgrades are not supported by the gateway.");
    }
}
