using System.Net.Http.Headers;

namespace AiConvertor.Spi.Policies;

/// <summary>Derlenmiş bir politika örneği. Dört kancanın da varsayılan uygulaması vardır; politika gerekenleri uygular.</summary>
/// <remarks>
/// Tek örnek eşzamanlı isteklerde paylaşılır; uygulama thread-safe olmalıdır. Örnekler dispose edilmez; kaynaklar
/// fabrikada tutulur. Kancadaki istisna isteği 500 ERR-500 ile sonlandırır.
/// </remarks>
public interface IPolicy
{
    /// <summary>
    /// Rota, metot ve yükseltme kararından sonra, yük dengelemeden önce, istek sırasıyla çağrılır. Ret dönerse sonraki
    /// politikalar ve backend çağrılmaz.
    /// </summary>
    /// <remarks>
    /// İzinli yan etkiler: yanıt yazılmaz ya da başlatılmaz; <c>Request.Method</c>, <c>Request.Path</c> ve
    /// <c>Request.QueryString</c> değiştirilmez (Gateway her kancadan sonra denetler ve ihlali politika hatası sayar).
    /// Gövde yalnız <see cref="PolicyContext.ReadRequestBodyAsync"/> ile okunur; <c>Request.Body</c> doğrudan okunmaz.
    /// </remarks>
    ValueTask<PolicyOutcome> OnRequestAsync(PolicyContext context, CancellationToken cancellationToken)
        => new(PolicyOutcome.Continue);

    /// <summary>Backend'e gidecek isteğin başlıklarını (içerik başlıkları hariç) değiştirir.</summary>
    /// <remarks>
    /// <para>
    /// Gateway başlık kuralları (X-Forwarded-*, korelasyon, traceparent, hop-by-hop ve <c>Connection</c>'da listelenen
    /// başlıkların silinmesi) uygulandıktan sonra, istek sırasıyla çağrılır; istemci <c>Connection</c> ile politikanın
    /// başlığını sildiremez. İstek satırına ve gövdeye erişim yoktur. Upstream denemesi başına çağrılabilir (retry ve
    /// failover); uygulama idempotent olmalıdır.
    /// </para>
    /// <para>
    /// Kanca şu başlıkları eklemez, değiştirmez ve silmez: <c>Host</c>; hop-by-hop ve çerçeve başlıkları
    /// (<c>Connection</c>, <c>Keep-Alive</c>, <c>Proxy-Connection</c>, <c>TE</c>, <c>Trailer</c>,
    /// <c>Transfer-Encoding</c>, <c>Upgrade</c>, <c>Expect</c>); Gateway'in yazdığı başlıklar (<c>X-Forwarded-</c>
    /// önekli adlar, <c>X-Correlation-ID</c>, <c>traceparent</c>, <c>tracestate</c>); Gateway'in sildiği istemci kaynaklı
    /// başlıklar (liste: <c>docs/snapshot-bicimi.md</c> "İletilen başlıklar"). İhlal politika hatasıdır ve istek 500
    /// ERR-500 ile sonlanır; Gateway her kancadan sonra denetler (1.1).
    /// </para>
    /// </remarks>
    ValueTask OnBackendRequestAsync(PolicyContext context, HttpRequestHeaders headers, CancellationToken cancellationToken)
        => ValueTask.CompletedTask;

    /// <summary>
    /// Yalnız backend yanıtında, yanıt başlıkları istemciye gönderilmeden önce, yanıt sırasıyla çağrılır; Gateway'in
    /// ürettiği hata yanıtlarında çağrılmaz.
    /// </summary>
    /// <remarks>
    /// Yalnız <c>Response.Headers</c> değiştirilir; durum kodu değiştirilmez, gövde yazılmaz (Gateway denetler). Proxy'nin
    /// hata işleme koşuluna (FR-2.9) uyan backend yanıtında yanıt aşaması yerine hata aşaması çalışır;
    /// <see cref="OnErrorResponseAsync"/>'in varsayılan uygulaması bu yanıtta bu kancayı çağırır.
    /// </remarks>
    ValueTask OnResponseAsync(PolicyContext context, CancellationToken cancellationToken)
        => ValueTask.CompletedTask;

    /// <summary>
    /// Yalnız hata aşamasında, hata yanıtının başlıkları istemciye gönderilmeden önce, yanıt sırasıyla çağrılır
    /// (FR-4.2 Hata Hattı).
    /// </summary>
    /// <remarks>
    /// <para>
    /// Çağrıldığı yanıtlar: rota bulunduktan sonra Gateway'in ürettiği hata yanıtları (politika reddi, gövde hataları,
    /// 502/503/504; 404, 405, rota öncesi 400 ve ERR-500 hariç) ve proxy'nin <c>error_handling</c> koşuluna uyan backend
    /// yanıtları (FR-2.9). Bu yanıtlarda Gateway yanıt aşamasını çalıştırmaz; <see cref="OnResponseAsync"/> yalnız
    /// varsayılan uygulama üzerinden çağrılır. <c>error_handling</c> tanımlı değilse backend yanıtlarında 1.0 davranışı
    /// birebir sürer. Sıra yanıt sırasıdır: kategori sırası; aynı kategoride endpoint → proxy.
    /// </para>
    /// <para>
    /// Varsayılan uygulama (köprü): kaynak <see cref="PolicyErrorSource.Backend"/> ise <see cref="OnResponseAsync"/>'i
    /// aynı bağlam ve belirteçle çağırır; <see cref="PolicyErrorSource.Gateway"/> ise hiçbir şey yapmaz. Böylece 1.0
    /// politikası koşula uyan backend yanıtını 1.0'daki gibi görür. Kancayı geçersiz kılan politikada köprü çalışmaz.
    /// </para>
    /// <para>
    /// İzinli yan etkiler: yalnız <c>Response.Headers</c> değiştirilir; durum kodu değiştirilmez, gövde yazılmaz, yanıt
    /// başlatılmaz. Kaynak Gateway iken Gateway ayrılmış adlardaki değişikliği geri alır: <c>Content-</c> önekli adlar,
    /// hop-by-hop adlar, <c>X-Correlation-ID</c>, <c>X-Content-Type-Options</c>, <c>Allow</c>, <c>Retry-After</c>.
    /// Kaynak Backend iken yanıt aşamasının kuralları geçerlidir. İstisna ya da ihlal isteği 500 ERR-500 ile sonlandırır;
    /// hata aşaması o yanıt için yeniden çalışmaz.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="error"/> null.</exception>
    ValueTask OnErrorResponseAsync(PolicyContext context, PolicyErrorResponse error, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(error);
        return error.Source == PolicyErrorSource.Backend
            ? OnResponseAsync(context, cancellationToken)
            : ValueTask.CompletedTask;
    }
}
