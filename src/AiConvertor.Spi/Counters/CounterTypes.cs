namespace AiConvertor.Spi.Counters;

/// <summary>Sayacın tutarlılık modu (FR-4.8, K-005).</summary>
public enum CounterSyncMode
{
    /// <summary>Yalnız süreç belleği.</summary>
    Local = 0,

    /// <summary>
    /// Yerel sayaç ve periyodik dağıtık birleştirme (K-005). Birleştirme uygulanmamış depo bunu <see cref="Local"/> gibi
    /// işler.
    /// </summary>
    LocalMerge = 1,

    /// <summary>Katı dağıtık mod için ayrılmıştır. Desteklemeyen depo <see cref="NotSupportedException"/> fırlatır.</summary>
    Strict = 2,
}

/// <summary>Sabit pencere uzunluğu. Pencereler UTC'ye hizalıdır: dakika, saat, gün ya da takvim ayı.</summary>
public enum QuotaWindow
{
    Minute = 0,
    Hour = 1,
    Day = 2,
    Month = 3,
}

/// <summary>Sayaç anahtarı. Eşitlik ordinal dize karşılaştırmasıyladır.</summary>
/// <remarks>
/// Kurallar (ayrıntı: docs/eklenti-spi.md "Sayaç deposu" → <c>CounterKey</c>):
/// <list type="bullet">
/// <item><description>
/// Secret yok: <c>Partition</c> secret taşımaz. API anahtarı, token ya da parola gibi bir kimlik bilgisi yerine onun
/// kararlı kimliği ya da anahtarlı bir özeti kullanılır.
/// </description></item>
/// <item><description>
/// CP'de saklama: <see cref="CounterSyncMode.LocalMerge"/> sayaçlarının <c>Scope</c> ve <c>Partition</c> değerleri iç
/// protokolle kontrol düzlemine gider. Kontrol düzlemi <c>Partition</c>'ı depoya yazmadan önce kuruluma özgü anahtarla
/// takma adlandırır (<c>h1:</c> özeti, K-027); <c>Scope</c> değişmeden saklanır. Satır CP deposunda en çok 32 gün saklanır
/// ve yedeklere girer.
/// </description></item>
/// <item><description>
/// Birleştirme: <c>Scope</c> ve <c>Partition</c> iç protokolün anahtar kuralına (1–256 karakter, sınırlı karakter kümesi)
/// uymazsa sayaç Worker başına (<see cref="CounterSyncMode.Local"/> gibi) sayılır.
/// </description></item>
/// </list>
/// </remarks>
/// <param name="Scope">
/// Kararlı durum kapsamı: yapılandırmadan türetilen, sayısı sınırlı bir değer; <c>PolicyCreateContext.ScopeKey</c> ya da
/// ona sabit bir ek. İstekten gelen veri (istemci adresi, consumer ya da kiracı kimliği) <c>Scope</c>'a değil
/// <c>Partition</c>'a girer.
/// </param>
/// <param name="Partition">
/// Kapsam içindeki bölüm (ör. istemci adresi); null, boş dizeden farklı bir anahtardır. Secret taşımaz.
/// </param>
public readonly record struct CounterKey(string Scope, string? Partition);

/// <summary>
/// Token bucket: kova <paramref name="Capacity"/> jetonla dolu başlar ve her <paramref name="RefillPeriod"/> başına
/// <paramref name="Capacity"/> jeton sürekli dolar.
/// </summary>
public readonly record struct TokenBucketSpec(long Capacity, TimeSpan RefillPeriod, CounterSyncMode SyncMode);

/// <summary>Sabit pencere: her <paramref name="Window"/> içinde en çok <paramref name="Limit"/> birim.</summary>
public readonly record struct FixedWindowSpec(long Limit, QuotaWindow Window, CounterSyncMode SyncMode);

/// <summary>
/// Kayan pencere sayacı (SPI 1.2): son <paramref name="Window"/> içinde, önceki pencerenin sayımı ağırlıklandırılarak, en
/// çok <paramref name="Limit"/> birim. Pencereler Unix dönemine hizalıdır; anlam
/// <see cref="ICounterStore.TryIncrementSlidingAsync"/>'tedir.
/// </summary>
/// <remarks>Diğer spec tipleri gibi argüman doğrulamaz; kuralları depo uygular.</remarks>
public readonly record struct SlidingWindowSpec(long Limit, TimeSpan Window, CounterSyncMode SyncMode);

/// <summary>Sayaç kararı.</summary>
/// <param name="Allowed">İzin verildi mi. İzin yoksa sayaç değişmemiştir.</param>
/// <param name="Remaining">Karardan sonra kalan tam birim.</param>
/// <param name="RetryAfter">İzin verildiyse sıfır; değilse aynı maliyetin karşılanacağı süre.</param>
/// <param name="Reset">Kovanın dolmasına ya da pencerenin bitmesine kalan süre.</param>
public readonly record struct CounterDecision(bool Allowed, long Remaining, TimeSpan RetryAfter, TimeSpan Reset);
