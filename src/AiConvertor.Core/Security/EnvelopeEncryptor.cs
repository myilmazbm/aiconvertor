using System.Security.Cryptography;
using System.Text;

namespace AiConvertor.Core.Security;

/// <summary>
/// Zarf şifreleme v1 (docs/anahtar-yonetimi.md): her değer yeni bir rastgele veri anahtarıyla (DEK) AES-256-GCM ile
/// şifrelenir; DEK master key ile sarılıp zarfın başlığına yazılır.
/// </summary>
/// <remarks>
/// Başlık 97 bayttır: sürüm (1) ‖ master key kimliği (8) ‖ sarma nonce'u (12) ‖ sarılmış DEK (32) ‖ sarma etiketi (16)
/// ‖ veri nonce'u (12) ‖ veri etiketi (16); ardından düz metinle aynı uzunlukta şifreli metin gelir. Sarma AAD'si
/// bayt[0..8]'dir; veri AAD'si sürüm baytı ‖ associated data'dır. Anahtar kimliği veri AAD'sine girmez, böylece master
/// key rotasyonu yalnız bayt[1..68]'i yeniden sarar. Associated data, değerin başka bir belgeye ya da alana
/// taşınmasını engelleyen alan koordinatıdır (ör. <c>variable//API_KEY#value</c>).
/// </remarks>
public sealed class EnvelopeEncryptor
{
    internal const string Prefix = "enc:v1:";
    internal const byte Version = 1;
    internal const int HeaderSize = 97;

    internal const int KeyIdOffset = 1;
    internal const int WrapNonceOffset = 9;
    internal const int WrappedKeyOffset = 21;
    internal const int WrapTagOffset = 53;
    internal const int DataNonceOffset = 69;
    internal const int DataTagOffset = 81;

    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int DataKeySize = 32;

    // Sessiz U+FFFD dönüşümü secret'ı değiştirirdi; geçersiz metin reddedilir.
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly MasterKey _masterKey;

    /// <summary>Verilen master key ile şifreleyen ve çözen nesne oluşturur. Master key'in ömrü çağırandadır.</summary>
    /// <exception cref="PlatformNotSupportedException">Platform AES-GCM desteklemiyor.</exception>
    public EnvelopeEncryptor(MasterKey masterKey)
    {
        ArgumentNullException.ThrowIfNull(masterKey);
        if (!AesGcm.IsSupported)
        {
            throw new PlatformNotSupportedException("AES-GCM is not supported on this platform.");
        }

        _masterKey = masterKey;
    }

    /// <summary><paramref name="plaintext"/>'i şifreler; sonuç 97 + düz metin uzunluğunda bir zarftır.</summary>
    public byte[] Encrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        var envelope = new byte[HeaderSize + plaintext.Length];
        var span = envelope.AsSpan();
        span[0] = Version;
        _masterKey.KeyIdBytes.CopyTo(span.Slice(KeyIdOffset, MasterKey.KeyIdSize));
        RandomNumberGenerator.Fill(span.Slice(WrapNonceOffset, NonceSize));
        RandomNumberGenerator.Fill(span.Slice(DataNonceOffset, NonceSize));

        Span<byte> dataKey = stackalloc byte[DataKeySize];
        try
        {
            RandomNumberGenerator.Fill(dataKey);
            using (var wrap = new AesGcm(_masterKey.Key, TagSize))
            {
                wrap.Encrypt(
                    span.Slice(WrapNonceOffset, NonceSize),
                    dataKey,
                    span.Slice(WrappedKeyOffset, DataKeySize),
                    span.Slice(WrapTagOffset, TagSize),
                    span[..WrapNonceOffset]);
            }

            using var data = new AesGcm(dataKey, TagSize);
            data.Encrypt(
                span.Slice(DataNonceOffset, NonceSize),
                plaintext,
                span[HeaderSize..],
                span.Slice(DataTagOffset, TagSize),
                DataAad(associatedData));
            return envelope;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataKey);
        }
    }

    /// <summary>Zarfı çözer ve düz metni döndürür.</summary>
    /// <exception cref="EnvelopeDecryptionException">Zarf çözülemedi; neden <see cref="EnvelopeDecryptionException.Reason"/>'dadır.</exception>
    public byte[] Decrypt(ReadOnlySpan<byte> envelope, ReadOnlySpan<byte> associatedData)
    {
        if (envelope.Length < HeaderSize || envelope[0] != Version)
        {
            throw new EnvelopeDecryptionException(EnvelopeFailure.Format);
        }

        if (!envelope.Slice(KeyIdOffset, MasterKey.KeyIdSize).SequenceEqual(_masterKey.KeyIdBytes))
        {
            throw new EnvelopeDecryptionException(EnvelopeFailure.KeyMismatch);
        }

        Span<byte> dataKey = stackalloc byte[DataKeySize];
        try
        {
            using (var wrap = new AesGcm(_masterKey.Key, TagSize))
            {
                wrap.Decrypt(
                    envelope.Slice(WrapNonceOffset, NonceSize),
                    envelope.Slice(WrappedKeyOffset, DataKeySize),
                    envelope.Slice(WrapTagOffset, TagSize),
                    dataKey,
                    envelope[..WrapNonceOffset]);
            }

            var plaintext = new byte[envelope.Length - HeaderSize];
            using var data = new AesGcm(dataKey, TagSize);
            data.Decrypt(
                envelope.Slice(DataNonceOffset, NonceSize),
                envelope[HeaderSize..],
                envelope.Slice(DataTagOffset, TagSize),
                plaintext,
                DataAad(associatedData));
            return plaintext;
        }
        catch (CryptographicException)
        {
            // Etiket uyuşmazlığı; iç istisna ve ayrıntı dışarı verilmez. AesGcm başarısızlıkta hedefi sıfırlar.
            throw new EnvelopeDecryptionException(EnvelopeFailure.Integrity);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataKey);
        }
    }

    /// <summary>UTF-8 metni şifreler; sonuç <c>enc:v1:</c> + zarfın standart base64 yazımıdır.</summary>
    /// <exception cref="ArgumentException">Metin geçerli UTF-16 değil (eşi olmayan vekil karakter).</exception>
    public string EncryptString(string plaintext, string associatedData)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        ArgumentNullException.ThrowIfNull(associatedData);
        var ad = GetUtf8(associatedData, nameof(associatedData));
        var bytes = GetUtf8(plaintext, nameof(plaintext));
        try
        {
            return Prefix + Convert.ToBase64String(Encrypt(bytes, ad));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary><see cref="EncryptString"/> çıktısını çözer.</summary>
    /// <exception cref="EnvelopeDecryptionException">Değer çözülemedi; neden <see cref="EnvelopeDecryptionException.Reason"/>'dadır.</exception>
    public string DecryptString(string value, string associatedData)
    {
        ArgumentNullException.ThrowIfNull(value);
        ArgumentNullException.ThrowIfNull(associatedData);
        var ad = GetUtf8(associatedData, nameof(associatedData));
        if (!IsEnvelopeString(value))
        {
            throw new EnvelopeDecryptionException(EnvelopeFailure.Format);
        }

        byte[] envelope;
        try
        {
            envelope = Convert.FromBase64String(value[Prefix.Length..]);
        }
        catch (FormatException)
        {
            throw new EnvelopeDecryptionException(EnvelopeFailure.Format);
        }

        var bytes = Decrypt(envelope, ad);
        try
        {
            return StrictUtf8.GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            // Bayt API'siyle şifrelenmiş, UTF-8 olmayan içerik; metin olarak çözülemez.
            throw new EnvelopeDecryptionException(EnvelopeFailure.Format);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>Değer <c>enc:v1:</c> önekiyle başlıyorsa true (ordinal).</summary>
    public static bool IsEnvelopeString(string? value) =>
        value is not null && value.StartsWith(Prefix, StringComparison.Ordinal);

    private static byte[] DataAad(ReadOnlySpan<byte> associatedData)
    {
        var aad = new byte[1 + associatedData.Length];
        aad[0] = Version;
        associatedData.CopyTo(aad.AsSpan(1));
        return aad;
    }

    private static byte[] GetUtf8(string value, string paramName)
    {
        try
        {
            return StrictUtf8.GetBytes(value);
        }
        catch (EncoderFallbackException)
        {
            // BCL mesajı hatalı karakteri içerir; secret'tan parça sızmasın diye sabit mesaj verilir.
            throw new ArgumentException("The value is not valid UTF-16 text.", paramName);
        }
    }
}
