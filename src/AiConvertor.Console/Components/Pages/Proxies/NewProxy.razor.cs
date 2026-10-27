using AiConvertor.Console.Components.Shared;

namespace AiConvertor.Console.Components.Pages.Proxies;

/// <summary>
/// Yeni proxy (T-M8-09 Tasarım 1; FR-1.1): oluşturma modunda <see cref="JsonEditor"/>. Metin
/// <c>POST /v1/proxies</c>'e olduğu gibi gider; doğrulama sunucudadır. 201 → 302 <c>/console/proxies/{id}</c>; öteki
/// yanıt hata görünümüdür ve metin korunur.
/// </summary>
/// <remarks>
/// Başlangıç metni değiştirilmeden kaydedilebilen en küçük REST taslağıdır. Hedef adresi <c>${UPSTREAM_URL}</c>
/// değişkenidir: kayıt değişkenli hedefin URL denetimini dağıtıma bırakır ve konsol mutlak adres sabiti taşımaz.
/// <c>/console/proxies/new</c> ve <c>/console/proxies/import</c> yolları proxy yolundan önce eşleşir: <c>new</c> ve
/// <c>import</c> kimlikli proxy'lerin sayfası bu yollardan açılmaz.
/// </remarks>
public partial class NewProxy
{
    /// <summary>Düzenleyicinin başlangıç metni.</summary>
    internal const string Draft = """
        {
          "id": "new-proxy",
          "name": "new-proxy",
          "type": "rest",
          "base_path": "/new-proxy",
          "endpoints": [{"path": "/"}],
          "upstream": {"targets": [{"url": "${UPSTREAM_URL}"}]}
        }
        """;
}
