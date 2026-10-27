using System.Diagnostics.CodeAnalysis;

namespace AiConvertor.Core.Net;

/// <summary>
/// URL'nin yetkili kısmının (authority) ham metinde bulunması. <see cref="Uri"/> ayrıştırmasından önce çalışır: joker
/// ve kullanıcı bilgisi gibi kuralları <see cref="Uri"/>'nin normalleştirmediği metin üzerinde denetlemek içindir.
/// </summary>
public static class UrlAuthority
{
    /// <summary>
    /// Yetkili kısım, <c>://</c>'dan sonraki ilk <c>/</c>, <c>\</c>, <c>?</c> ya da <c>#</c> karakterine kadar olan
    /// kısımdır; <paramref name="remainder"/> o karakterden başlayan kalan metindir (yoksa boş). <c>://</c> yoksa ya da
    /// metnin başındaysa false döner; o durumda <paramref name="remainder"/> boştur.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="value"/> null.</exception>
    public static bool TrySplit(string value, [NotNullWhen(true)] out string? authority, out string remainder)
    {
        ArgumentNullException.ThrowIfNull(value);

        authority = null;
        remainder = "";
        var separator = value.IndexOf("://", StringComparison.Ordinal);
        if (separator <= 0)
        {
            return false;
        }

        var start = separator + 3;
        var end = value.AsSpan(start).IndexOfAny("/\\?#");
        end = end < 0 ? value.Length : start + end;
        authority = value[start..end];
        remainder = value[end..];
        return true;
    }
}
