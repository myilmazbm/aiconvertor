using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Unicode;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Policies.Authentication;

/// <summary>
/// <c>Authorization: Basic</c> ayrıştırması (RFC 7617; docs/politikalar.md "basic-auth", "proxy-key"). basic-auth ve
/// proxy-key aynı kuralları kullanır: şema, uzunluk sınırı, base64 ve UTF-8 kuralı ve ilk <c>:</c>'den bölme.
/// </summary>
internal static class BasicCredentials
{
    /// <summary><c>Basic</c>'ten sonraki değerin en büyük uzunluğu; aşan değer çözülmeden reddedilir.</summary>
    internal const int MaxLength = 1024;

    private const string Scheme = "Basic";
    private const int MaxDecodedLength = MaxLength / 4 * 3;

    // Standart, dolgulu base64; boşluk kabul edilmez (Convert boşluğu yok sayardı).
    private static readonly SearchValues<char> Base64Chars =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=");

    /// <summary>Çözülen kullanıcı kimliğinin ve parolanın doğrulayıcısı; değerler yalnız çağrı süresince geçerlidir.</summary>
    internal delegate bool Verifier<TState>(TState state, ReadOnlySpan<char> userId, ReadOnlySpan<char> password);

    /// <summary>
    /// İsteğin Basic kimlik bilgisini okur ve doğrulayıcıya verir. <c>Authorization</c> yok ya da şeması <c>Basic</c> değil →
    /// <see cref="BasicResult.Missing"/>. Birden çok satır, <see cref="MaxLength"/>'i aşan, base64 ya da UTF-8 olmayan,
    /// <c>:</c> içermeyen değer ya da doğrulayıcının reddi → <see cref="BasicResult.Invalid"/>. İlk <c>:</c>'den öncesi
    /// kullanıcı kimliği, sonrası paroladır. Çözme tamponları dönüşten önce sıfırlanır.
    /// </summary>
    internal static BasicResult Authenticate<TState>(HttpRequest request, TState state, Verifier<TState> verify)
    {
        var values = request.Headers.Authorization;
        if (values.Count > 1)
        {
            return BasicResult.Invalid;
        }

        if (values.Count == 0 || !TryGetCredentials(values[0], out var credentials))
        {
            return BasicResult.Missing;
        }

        return Verify(credentials, state, verify) ? BasicResult.Valid : BasicResult.Invalid;
    }

    // RFC 9110 §11.4: credentials = auth-scheme [ 1*SP token68 ]; şema yalnız ASCII'de büyük/küçük harf duyarsızdır.
    // OrdinalIgnoreCase değil: o, ASCII dışı harfleri de katlar ('ı' → 'I'; "Basıc" Basic sayılırdı).
    private static bool TryGetCredentials(ReadOnlySpan<char> value, out ReadOnlySpan<char> credentials)
    {
        credentials = default;
        value = value.Trim(' ');
        if (value.Length < Scheme.Length || !Ascii.EqualsIgnoreCase(value[..Scheme.Length], Scheme)
            || (value.Length > Scheme.Length && value[Scheme.Length] != ' '))
        {
            return false;
        }

        credentials = value[Scheme.Length..].TrimStart(' ');
        return true;
    }

    private static bool Verify<TState>(ReadOnlySpan<char> credentials, TState state, Verifier<TState> verify)
    {
        if (credentials.Length > MaxLength || credentials.ContainsAnyExcept(Base64Chars))
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[MaxDecodedLength];
        Span<char> chars = stackalloc char[MaxDecodedLength];
        var written = 0;
        var length = 0;
        try
        {
            if (!Convert.TryFromBase64Chars(credentials, bytes, out written) || !Utf8.IsValid(bytes[..written]))
            {
                return false;
            }

            length = Encoding.UTF8.GetChars(bytes[..written], chars);
            var text = chars[..length];
            var colon = text.IndexOf(':');
            return colon >= 0 && verify(state, text[..colon], text[(colon + 1)..]);
        }
        finally
        {
            // Tamponlar parolayı taşır; başarısız çözme de tampona kısmen yazmış olabilir (written 0 kalır).
            CryptographicOperations.ZeroMemory(bytes);
            chars[..length].Clear();
        }
    }
}

/// <summary><see cref="BasicCredentials.Authenticate"/>'in sonucu.</summary>
internal enum BasicResult
{
    /// <summary>Doğrulayıcı kimlik bilgisini kabul etti.</summary>
    Valid,

    /// <summary><c>Authorization</c> yok ya da şeması <c>Basic</c> değil (401 <c>ERR-401</c>).</summary>
    Missing,

    /// <summary>Kimlik bilgisi okunamadı ya da doğrulanamadı (401 <c>ERR-402</c>).</summary>
    Invalid,
}
