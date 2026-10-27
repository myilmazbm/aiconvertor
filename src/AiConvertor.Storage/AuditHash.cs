using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace AiConvertor.Storage;

/// <summary>
/// Audit hash zincirinin kütüphaneden bağımsız kanonik biçimi (<c>aic-audit-v1</c>, docs/depolama.md "Audit hash").
/// Girdi: ASCII <c>aic-audit-v1</c> (12 bayt, uzunluksuz) ‖ seq (int64 big-endian) ‖ sırayla at, actor, action, target,
/// details ve previousHash için uint32 big-endian UTF-8 bayt uzunluğu ‖ UTF-8 baytları. Hash, SHA-256'nın küçük harf
/// hex yazımıdır.
/// </summary>
public static class AuditHash
{
    /// <summary>İlk audit satırının önceki hash'i: 64 × <c>0</c>.</summary>
    public const string Genesis = "0000000000000000000000000000000000000000000000000000000000000000";

    // Eşi olmayan vekil karakter U+FFFD'ye çevrilmez, reddedilir: veritabanı dizeyi UTF-8'e çevirirken aynı değişimi
    // yapacağından hash saklanan değerle uyuşmaz ve zincir doğrulanamaz hale gelirdi.
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private static ReadOnlySpan<byte> Prefix => "aic-audit-v1"u8;

    /// <summary>
    /// Audit satırının hash'ini hesaplar. <paramref name="at"/> saklanan kanonik zaman metnidir. Geçersiz UTF-16
    /// (eşi olmayan vekil) içeren alan <see cref="ArgumentException"/> fırlatır.
    /// </summary>
    public static string Compute(
        long sequence, string at, string actor, string action, string target, string details, string previousHash)
    {
        string[] fields = [at, actor, action, target, details, previousHash];
        var length = Prefix.Length + sizeof(long);
        foreach (var field in fields)
        {
            ArgumentNullException.ThrowIfNull(field);
            length += sizeof(uint) + StrictUtf8.GetByteCount(field);
        }

        var buffer = new byte[length];
        var span = buffer.AsSpan();
        Prefix.CopyTo(span);
        span = span[Prefix.Length..];
        BinaryPrimitives.WriteInt64BigEndian(span, sequence);
        span = span[sizeof(long)..];
        foreach (var field in fields)
        {
            var written = StrictUtf8.GetBytes(field, span[sizeof(uint)..]);
            BinaryPrimitives.WriteUInt32BigEndian(span, (uint)written);
            span = span[(sizeof(uint) + written)..];
        }

        return Convert.ToHexStringLower(SHA256.HashData(buffer));
    }
}
