namespace AiConvertor.Spi;

/// <summary>
/// Eklenti SPI sözleşmesinin sürümü (MR-10, K-017). Derlemenin <c>AssemblyVersion</c> Major ve Minor'ı daima bu
/// değerlerle aynıdır.
/// </summary>
/// <remarks>
/// Const'lar eklentiye derleme anında gömülür; eklentideki değer "eklentinin derlendiği SPI sürümü" anlamını taşır.
/// Kırıcı değişiklik (tip ya da üye silme; imza, anlam ya da enum sayısal değeri değişikliği; varsayılan uygulamanın
/// kaldırılması; <c>required</c> eklenmesi) Major'ı artırır ve yalnız ürünün ana sürümünde yapılır. Geriye uyumlu ekleme
/// (yeni tip, varsayılan uygulamalı arayüz üyesi, yeni enum değeri, isteğe bağlı <c>init</c> özelliği) Minor'ı artırır.
/// Her iki durumda genel API taban çizgisi (<c>tests/AiConvertor.Spi.Tests/PublicApi/spi-public-api.txt</c>) aynı
/// değişiklikte güncellenir.
/// </remarks>
public static class SpiVersion
{
    public const int Major = 1;
    public const int Minor = 5;
}
