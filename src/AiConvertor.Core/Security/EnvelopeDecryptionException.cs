namespace AiConvertor.Core.Security;

/// <summary>Zarfın çözülememe nedeni (docs/anahtar-yonetimi.md).</summary>
public enum EnvelopeFailure
{
    /// <summary>Girdi zarf biçiminde değil: kısa girdi, bilinmeyen sürüm, <c>enc:v1:</c> öneki yok ya da bozuk base64.</summary>
    Format = 0,

    /// <summary>Zarf başka bir master key ile şifrelenmiş.</summary>
    KeyMismatch = 1,

    /// <summary>Sarma ya da veri etiketi doğrulanamadı: zarf değişmiş ya da associated data farklı.</summary>
    Integrity = 2,
}

/// <summary>
/// Zarf çözülemediğinde fırlatılır. Mesaj her nedende aynıdır ve iç istisna taşınmaz; neden yalnız
/// <see cref="Reason"/>'dadır.
/// </summary>
public sealed class EnvelopeDecryptionException : Exception
{
    internal const string FixedMessage = "The encrypted value could not be decrypted.";

    internal EnvelopeDecryptionException(EnvelopeFailure reason)
        : base(FixedMessage)
    {
        Reason = reason;
    }

    /// <summary>Çözme hatasının nedeni.</summary>
    public EnvelopeFailure Reason { get; }
}
