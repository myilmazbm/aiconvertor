using System.Security.Cryptography;

namespace AiConvertor.Core.Security;

/// <summary>
/// Zarf şifrelemesinin kök anahtarı (docs/anahtar-yonetimi.md): tam 32 baytlık AES-256 anahtarı. Anahtar baytları
/// genel API'de dışarı verilmez; <see cref="ToString"/> yalnız <see cref="KeyId"/>'yi yazar.
/// </summary>
public sealed class MasterKey : IDisposable
{
    internal const int KeySize = 32;
    internal const int KeyIdSize = 8;

    // Sabitlenmiş dizi: GC sıkıştırması anahtarın silinmeyen kopyalarını bellekte bırakmasın.
    private readonly byte[] _key;
    private readonly byte[] _keyId;
    private bool _disposed;

    private MasterKey(byte[] key)
    {
        _key = key;
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(key, hash);
        _keyId = hash[..KeyIdSize].ToArray();
        KeyId = Convert.ToHexStringLower(_keyId);
    }

    /// <summary>Anahtarın kimliği: SHA-256(anahtar)'ın ilk 8 baytı, küçük harf 16 hex karakter.</summary>
    public string KeyId { get; }

    /// <summary>Zarf başlığına yazılan 8 baytlık kimlik.</summary>
    internal ReadOnlySpan<byte> KeyIdBytes => _keyId;

    /// <summary>Anahtar baytları; Dispose sonrası <see cref="ObjectDisposedException"/>.</summary>
    internal ReadOnlySpan<byte> Key
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _key;
        }
    }

    /// <summary>Verilen 32 bayttan bir kopya alarak anahtar oluşturur.</summary>
    /// <exception cref="ArgumentException">Uzunluk 32 bayt değil.</exception>
    public static MasterKey FromBytes(ReadOnlySpan<byte> key)
    {
        if (key.Length != KeySize)
        {
            throw new ArgumentException("A master key must be exactly 32 bytes long.", nameof(key));
        }

        var copy = GC.AllocateUninitializedArray<byte>(KeySize, pinned: true);
        key.CopyTo(copy);
        return new MasterKey(copy);
    }

    /// <summary>Kriptografik rastgele üreteçle yeni bir anahtar üretir.</summary>
    public static MasterKey Generate()
    {
        var key = GC.AllocateUninitializedArray<byte>(KeySize, pinned: true);
        RandomNumberGenerator.Fill(key);
        return new MasterKey(key);
    }

    /// <summary><c>MasterKey(&lt;KeyId&gt;)</c>; anahtar baytlarını içermez.</summary>
    public override string ToString() => $"MasterKey({KeyId})";

    /// <summary>Anahtar baytlarını sıfırlar. Sonrasında anahtarla şifreleme ve çözme yapılamaz.</summary>
    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_key);
        _disposed = true;
    }
}
