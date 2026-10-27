using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;

namespace AiConvertor.Core.Security;

/// <summary>
/// Konsol girişi aktarımının süreç başına anahtarı (K-025 2026-10-17 eki, K-037 (d); docs/mimari.md §7 "Yerel API
/// kanalı"): 32 rastgele bayt. Konsol anahtarı <see cref="HeaderValue"/> olarak iletir; kontrol düzlemi
/// <see cref="Matches"/> ile sabit zamanlı karşılaştırır. Aktarım yetki vermez; yalnız giriş kilidinin istemci anahtarını
/// seçer.
/// </summary>
/// <remarks>
/// Anahtar yalnız bellektedir: yapılandırmadan okunmaz, loglanmaz ve <see cref="ToString"/> çıktısına yazılmaz. DI
/// kaydını konsol yapar; kontrol düzlemi anahtarı DI'dan isteğe bağlı alır.
/// </remarks>
public sealed class ConsoleRelayKey
{
    /// <summary>Anahtarın bayt sayısı.</summary>
    internal const int KeySize = 32;

    /// <summary><see cref="HeaderValue"/>'nun uzunluğu: 32 baytın dolgusuz base64url metni.</summary>
    internal const int HeaderLength = 43;

    private readonly byte[] _key;

    private ConsoleRelayKey(byte[] key)
    {
        _key = key;
        HeaderValue = Base64Url.EncodeToString(key);
    }

    /// <summary>Başlık değeri: anahtarın dolgusuz base64url metni (43 karakter).</summary>
    public string HeaderValue { get; }

    /// <summary>Kriptografik rastgele 32 baytlık yeni anahtar.</summary>
    public static ConsoleRelayKey Create()
    {
        var key = new byte[KeySize];
        RandomNumberGenerator.Fill(key);
        return new ConsoleRelayKey(key);
    }

    /// <summary>
    /// Değer bu anahtarın başlık metniyse true. Değer çözülür ve baytlar sabit zamanlı karşılaştırılır
    /// (<see cref="CryptographicOperations.FixedTimeEquals"/>). Null, 43 karakter olmayan, base64url olmayan ya da tam
    /// 32 bayta çözülmeyen değer false'tur.
    /// </summary>
    public bool Matches(string? value)
    {
        if (value is not { Length: HeaderLength })
        {
            return false;
        }

        // Çözümün sonucu yalnız istemcinin değerine bağlıdır; anahtara bağlı tek adım sabit zamanlı karşılaştırmadır.
        Span<byte> decoded = stackalloc byte[KeySize];
        var matches = Base64Url.DecodeFromChars(value, decoded, out var consumed, out var written) == OperationStatus.Done
            && consumed == HeaderLength
            && written == KeySize
            && CryptographicOperations.FixedTimeEquals(decoded, _key);
        CryptographicOperations.ZeroMemory(decoded);
        return matches;
    }

    /// <summary>Yalnız tip adı; anahtar yazılmaz.</summary>
    public override string ToString() => nameof(ConsoleRelayKey);
}
