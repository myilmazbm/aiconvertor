using AiConvertor.Core.Sync;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.ControlPlane.Sync;

/// <summary>
/// İç dinleyicideki bir uç (docs/senkron-protokolu.md "İç dinleyici ve iş yükü kimliği"). DI'a bu tipte örnek olarak
/// kaydedilir; <see cref="InternalRouter"/> tabloyu başlangıçta bunlardan kurar. Yöntem ve yol ordinal eşleşir; sorgu
/// yola dahil değildir.
/// </summary>
/// <param name="Method">HTTP yöntemi (ör. <c>GET</c>); büyük harfle yazılır.</param>
/// <param name="Path">Tam yol (ör. <c>/internal/sync/v1/ca</c>).</param>
/// <param name="RequiresWorker">
/// true ise istek geçerli, süresi içinde (<paramref name="AllowsExpiredCertificate"/> uçta grace içinde) ve kayıt
/// defterinde güncel ya da önceki serili bir Worker sertifikası ister; false ise sertifika ve kayıt defteri denetimi
/// yapılmaz.
/// </param>
/// <param name="Handler">İşleyici; yanıtı kendisi yazar.</param>
/// <param name="MaxRequestBodyBytes">
/// İstek gövdesinin en büyük boyutu (bayt): 1..<see cref="SyncProtocol.MaxInternalBodyBytes"/>. Yönlendirici Kestrel
/// sınırını ve <c>Content-Length</c> ön denetimini bu değerle yapar; işleyici gövdeyi bu değerle okur.
/// </param>
/// <param name="AllowsExpiredCertificate">
/// true ise süresi en çok <see cref="SyncProtocol.RenewGracePeriod"/> önce dolmuş sertifika da kayıt defteri denetimine
/// geçer (grace renew, K-023 eki; yalnız <c>renew</c>). false ise süresi dolmuş sertifika 401
/// <c>client_certificate_expired</c> alır. Yalnız <paramref name="RequiresWorker"/> uçta anlamlıdır.
/// </param>
internal sealed record InternalEndpoint(
    string Method,
    string Path,
    bool RequiresWorker,
    Func<InternalRequest, Task> Handler,
    int MaxRequestBodyBytes = SyncProtocol.MaxJsonBodyBytes,
    bool AllowsExpiredCertificate = false);

/// <summary>
/// İşleyiciye verilen istek: HTTP bağlamı, eşleşen uç, (<see cref="InternalEndpoint.RequiresWorker"/> uçlarda) Worker ve
/// isteğin grace içinde, süresi dolmuş sertifikayla kabul edilip edilmediği.
/// </summary>
internal sealed class InternalRequest(HttpContext http, InternalEndpoint endpoint, WorkerIdentity? worker,
    bool expiredCertificate = false)
{
    public HttpContext Http { get; } = http;

    /// <summary>Yönlendiricinin eşleştirdiği uç; gövde sınırı buradan okunur.</summary>
    public InternalEndpoint Endpoint { get; } = endpoint;

    /// <summary>Doğrulanmış Worker; <see cref="InternalEndpoint.RequiresWorker"/> false olan uçlarda null'dır.</summary>
    public WorkerIdentity? Worker { get; } = worker;

    /// <summary>
    /// Sertifikanın süresi yönlendiricinin denetim anında dolmuştu ve istek grace içinde kabul edildi
    /// (<see cref="InternalEndpoint.AllowsExpiredCertificate"/>).
    /// </summary>
    public bool ExpiredCertificate { get; } = expiredCertificate;
}

/// <summary>
/// İstek anında doğrulanmış Worker kimliği: sertifikanın URI SAN'ından ortam ve id, sunulan seri (büyük harf hex) ve
/// sertifikanın bitiş anı (UTC).
/// </summary>
internal sealed record WorkerIdentity(string Environment, string WorkerId, string SerialHex, DateTimeOffset NotAfter);
