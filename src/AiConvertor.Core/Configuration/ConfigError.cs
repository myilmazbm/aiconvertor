namespace AiConvertor.Core.Configuration;

/// <summary>Bir yapılandırma hatası: JSON yolu, makine tarafından okunur kod ve sabit bir açıklama.</summary>
/// <param name="Path">Hatanın JSON yolu (ör. <c>$.proxies[0].base_path</c>).</param>
/// <param name="Code"><see cref="ConfigErrorCodes"/> sabitlerinden biri.</param>
/// <param name="Message">
/// Sabit İngilizce metin. Girdideki değeri içermez; snapshot'taki bir secret hata mesajı yoluyla loga sızmaz.
/// </param>
public sealed record ConfigError(string Path, string Code, string Message);
