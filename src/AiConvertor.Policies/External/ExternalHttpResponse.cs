namespace AiConvertor.Policies.External;

/// <summary><see cref="ExternalHttpClient"/> çağrısının taşıma düzeyindeki sonucu.</summary>
internal enum ExternalHttpFailure
{
    /// <summary>Yanıt alındı; durum ve gövde geçerlidir.</summary>
    None,

    /// <summary>Outbound Guard bağlantıyı reddetti (<c>OutboundBlockedException</c>).</summary>
    Blocked,

    /// <summary>Bağlantı, TLS ya da aktarım hatası (ad çözülemedi, güven yok, bağlantı kesildi).</summary>
    Connect,

    /// <summary>Çağrının toplam süresi doldu.</summary>
    Timeout,

    /// <summary>Gövde izin verilen bayt sayısını aştı.</summary>
    TooLarge,
}

/// <summary>
/// Dış kimlik sağlayıcısı yanıtı. Taşıma hatasında yalnız <see cref="Failure"/> anlamlıdır: durum 0, medya türü null,
/// gövde boştur. Gövde yalnız 2xx yanıtta okunur.
/// </summary>
/// <param name="Failure">Taşıma sonucu.</param>
/// <param name="Status">HTTP durum kodu.</param>
/// <param name="MediaType"><c>Content-Type</c>'ın parametresiz medya türü; yoksa ya da bozuksa null.</param>
/// <param name="Body">Gövde.</param>
internal sealed record ExternalHttpResponse(ExternalHttpFailure Failure, int Status, string? MediaType, ReadOnlyMemory<byte> Body)
{
    /// <summary>Taşıma hatası sonucu.</summary>
    internal static ExternalHttpResponse Failed(ExternalHttpFailure failure) => new(failure, 0, null, ReadOnlyMemory<byte>.Empty);
}
