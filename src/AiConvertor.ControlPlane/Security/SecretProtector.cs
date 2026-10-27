using System.Text;
using AiConvertor.Core.Security;

namespace AiConvertor.ControlPlane.Security;

/// <summary>
/// Kontrol düzleminin zarf şifrelemesi (docs/anahtar-yonetimi.md). Master key'i başlatıcı verir ve nesne ona sahip olur.
/// Associated data şifreli alanın koordinatıdır: <c>&lt;kind&gt;/&lt;ortam&gt;/&lt;id&gt;#&lt;alan&gt;</c>; global ortam
/// boş dizedir (ör. <c>variable//API_KEY#value</c>). Başlatıcıdan önce her çağrı <see cref="InvalidOperationException"/>
/// verir.
/// </summary>
internal sealed class SecretProtector : IDisposable
{
    // Sessiz U+FFFD dönüşümü koordinatı değiştirirdi; geçersiz metin reddedilir.
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private MasterKey? _masterKey;
    private EnvelopeEncryptor? _encryptor;

    /// <summary>Alan koordinatı: <c>&lt;kind&gt;/&lt;ortam&gt;/&lt;id&gt;#&lt;alan&gt;</c>.</summary>
    internal static string Coordinate(string kind, string environment, string id, string field) =>
        $"{kind}/{environment}/{id}#{field}";

    /// <summary>Master key'i alır ve sahiplenir. İkinci çağrı <see cref="InvalidOperationException"/> verir.</summary>
    internal void Initialize(MasterKey masterKey)
    {
        ArgumentNullException.ThrowIfNull(masterKey);
        var encryptor = new EnvelopeEncryptor(masterKey);
        if (Interlocked.CompareExchange(ref _masterKey, masterKey, null) is not null)
        {
            throw new InvalidOperationException("The secret protector is already initialized.");
        }

        Volatile.Write(ref _encryptor, encryptor);
    }

    public string Protect(string plaintext, string associatedData) => Encryptor.EncryptString(plaintext, associatedData);

    /// <exception cref="EnvelopeDecryptionException">Değer çözülemedi.</exception>
    public string Unprotect(string value, string associatedData) => Encryptor.DecryptString(value, associatedData);

    public byte[] Protect(ReadOnlySpan<byte> plaintext, string associatedData) =>
        Encryptor.Encrypt(plaintext, AssociatedDataBytes(associatedData));

    /// <exception cref="EnvelopeDecryptionException">Zarf çözülemedi.</exception>
    public byte[] Unprotect(ReadOnlySpan<byte> envelope, string associatedData) =>
        Encryptor.Decrypt(envelope, AssociatedDataBytes(associatedData));

    /// <summary>Master key baytlarını sıfırlar; sonraki şifreleme ve çözme <see cref="ObjectDisposedException"/> verir.</summary>
    public void Dispose() => Interlocked.Exchange(ref _masterKey, null)?.Dispose();

    private EnvelopeEncryptor Encryptor => Volatile.Read(ref _encryptor)
        ?? throw new InvalidOperationException("The secret protector is not initialized; the control plane has not started.");

    private static byte[] AssociatedDataBytes(string associatedData)
    {
        ArgumentNullException.ThrowIfNull(associatedData);
        try
        {
            return StrictUtf8.GetBytes(associatedData);
        }
        catch (EncoderFallbackException)
        {
            throw new ArgumentException("The associated data is not valid UTF-16 text.", nameof(associatedData));
        }
    }
}
