namespace AiConvertor.Core.Errors;

/// <summary>Veri düzlemi hata kataloğundaki bir tanım (docs/hata-kodlari.md).</summary>
/// <param name="Code">Kalıcı hata kodu (<c>ERR-</c> ve 3 rakam).</param>
/// <param name="Status">HTTP durum kodu.</param>
/// <param name="Message">İstemciye dönen sabit İngilizce mesaj.</param>
public sealed record ErrorDefinition(string Code, int Status, string Message);
