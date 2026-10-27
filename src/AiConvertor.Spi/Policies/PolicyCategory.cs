namespace AiConvertor.Spi.Policies;

/// <summary>Politika kategorisi (FR-4.2).</summary>
/// <remarks>
/// Sayısal değer yalnız kararlı kimliktir; sıra anlamı taşımaz. Kanonik yürütme sırası Gateway'in belgelenmiş sıra
/// tablosundadır (<c>docs/politikalar.md</c>). Yeni kategori sonraki sayısal değerle Minor artışla eklenir ve sıra
/// tablosunda gereken konuma girer.
/// </remarks>
public enum PolicyCategory
{
    /// <summary>Kimlik doğrulama ve yetkilendirme (IP listesi dahil).</summary>
    Security = 0,

    /// <summary>Hız sınırı, kota, eşzamanlılık (FR-4.8).</summary>
    Traffic = 1,

    /// <summary>İstek doğrulama.</summary>
    Validation = 2,

    /// <summary>Başlık ve içerik dönüşümü.</summary>
    Transformation = 3,

    /// <summary>Maskeleme.</summary>
    Masking = 4,
}

/// <summary>Politika türünün gövde erişim bildirimi (FR-2.10).</summary>
/// <remarks>
/// Gateway gövdeyi yalnız rotadaki bir politika bildirmişse tamponlar; bildirimsiz rotada istek akışla geçer.
/// Yanıt gövdesine erişim bu sürümde yoktur.
/// </remarks>
[Flags]
public enum PolicyBodyAccess
{
    /// <summary>Gövdeye erişilmez.</summary>
    None = 0,

    /// <summary>İstek gövdesi <see cref="PolicyContext.ReadRequestBodyAsync"/> ile okunur.</summary>
    ReadRequestBody = 1,
}
