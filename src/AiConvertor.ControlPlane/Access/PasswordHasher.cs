using System.Globalization;
using System.Security.Cryptography;

namespace AiConvertor.ControlPlane.Access;

/// <summary>Parola hash'i ve doğrulaması. DI tekilidir; testler kendi uygulamasını kaydedebilir.</summary>
internal interface IPasswordHasher
{
    string Hash(string password);

    /// <summary>Parola saklanan hash'le eşleşiyorsa true; bozuk saklı değer false'tur.</summary>
    bool Verify(string password, string stored);
}

/// <summary>
/// PBKDF2-SHA256: <c>pbkdf2-sha256$&lt;iterasyon&gt;$&lt;tuz base64&gt;$&lt;hash base64&gt;</c>, tuz 16 bayt, hash 32
/// bayt. Yeni hash <see cref="PasswordHashingOptions.Iterations"/> ile üretilir; doğrulama saklanan iterasyonla yapılır.
/// </summary>
internal sealed class PasswordHasher(PasswordHashingOptions options) : IPasswordHasher
{
    internal const string Algorithm = "pbkdf2-sha256";
    internal const int SaltSize = 16;
    internal const int HashSize = 32;

    public string Hash(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        Span<byte> salt = stackalloc byte[SaltSize];
        RandomNumberGenerator.Fill(salt);
        Span<byte> hash = stackalloc byte[HashSize];
        Rfc2898DeriveBytes.Pbkdf2(password, salt, hash, options.Iterations, HashAlgorithmName.SHA256);
        return Format(options.Iterations, salt, hash);
    }

    public bool Verify(string password, string stored)
    {
        ArgumentNullException.ThrowIfNull(password);
        Span<byte> salt = stackalloc byte[SaltSize];
        Span<byte> expected = stackalloc byte[HashSize];
        if (!TryParse(stored, out var iterations, salt, expected))
        {
            return false;
        }

        Span<byte> actual = stackalloc byte[HashSize];
        Rfc2898DeriveBytes.Pbkdf2(password, salt, actual, iterations, HashAlgorithmName.SHA256);
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }

    /// <summary>
    /// Biçime uyan ama hiçbir parolayla eşleşmeyen hash (rastgele tuz ve değer). Bilinmeyen kullanıcı adındaki doğrulama
    /// onunla yapılır; böylece yanıt süresi kullanıcının varlığını sızdırmaz.
    /// </summary>
    internal static string CreateUnusable(int iterations)
    {
        Span<byte> random = stackalloc byte[SaltSize + HashSize];
        RandomNumberGenerator.Fill(random);
        return Format(iterations, random[..SaltSize], random[SaltSize..]);
    }

    private static string Format(int iterations, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> hash) =>
        string.Create(CultureInfo.InvariantCulture,
            $"{Algorithm}${iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}");

    // Yalnız kanonik yazım kabul edilir: aynı baytlara çözülen başka bir yazım (baştaki sıfır, base64 dolgu bitleri)
    // bozuk sayılır; böylece saklı değerdeki her karakter değişikliği doğrulamayı bozar.
    private static bool TryParse(string? stored, out int iterations, Span<byte> salt, Span<byte> hash)
    {
        iterations = 0;
        var parts = stored?.Split('$');
        return parts is { Length: 4 }
            && string.Equals(parts[0], Algorithm, StringComparison.Ordinal)
            && int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out iterations)
            && iterations >= 1
            && string.Equals(parts[1], iterations.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal)
            && TryDecode(parts[2], salt)
            && TryDecode(parts[3], hash);
    }

    private static bool TryDecode(string text, Span<byte> destination) =>
        Convert.TryFromBase64String(text, destination, out var written)
        && written == destination.Length
        && string.Equals(Convert.ToBase64String(destination), text, StringComparison.Ordinal);
}
