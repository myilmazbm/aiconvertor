using System.Security.Cryptography;

namespace AiConvertor.Core.Security;

/// <summary>
/// İş parçacıkları arasında paylaşılacak asimetrik anahtarların ısıtılması (K-033): her modül paylaşılan anahtarı
/// yayımlamadan önce bunu çağırır (docs/kimlik.md "Anahtar kümesi", "Kimlik dizini").
/// </summary>
/// <remarks>
/// Windows'ta ECDsa anahtarı bir CNG tanıtıcısı taşır. Tanıtıcı, anahtarın ilk kullanımında kilitsiz olarak sahip
/// durumundan kopya durumuna geçer. Bu geçiş eşzamanlı ilk kullanımlarda yarışırsa başvuru sayımı bozulur: yerel anahtar
/// erken bırakılır, geçerli imza reddedilir ve sonlandırıcı süreci düşürür (T-M6b-DZ-08). Isıtma, geçişi anahtar
/// paylaşılmadan önce tek iş parçacığında yaptırır. Platformdan bağımsızdır; geçiş olmayan yerde etkisiz bir doğrulamadır.
/// </remarks>
public static class KeyWarmup
{
    private const int HashBytes = 32;

    /// <summary>
    /// Taze içe aktarılmış ya da üretilmiş anahtarı paylaşılmadan önce, tek iş parçacığında bir kez kullanır. Böylece
    /// platformun tanıtıcı geçişi (Windows CNG: sahip → kopya) paylaşımdan önce olur. Başarısızlıkta
    /// <see cref="CryptographicException"/> fırlatır; çağıran anahtarı kurmaz (fail-closed).
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> null.</exception>
    /// <exception cref="ArgumentException">Anahtar ECDsa ya da RSA değil.</exception>
    public static void Warm(AsymmetricAlgorithm key)
    {
        ArgumentNullException.ThrowIfNull(key);

        // İşlem, doğru uzunlukta sıfır bir imzanın doğrulamasıdır: yalnız genel anahtar gerekir ve CNG'de tanıtıcı
        // kopyalanır (dışa aktarma ve KeySize kopyalamaz). Sıfır imza hiçbir anahtarda geçerli değildir; sonuç kullanılmaz.
        Span<byte> hash = stackalloc byte[HashBytes];
        hash.Clear();
        switch (key)
        {
            case ECDsa ecdsa:
                _ = ecdsa.VerifyHash(hash, new byte[ecdsa.GetMaxSignatureSize(DSASignatureFormat.IeeeP1363FixedFieldConcatenation)]);
                break;
            case RSA rsa:
                _ = rsa.VerifyHash(hash, new byte[(rsa.KeySize + 7) / 8], HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                break;
            default:
                throw new ArgumentException("Only ECDsa and RSA keys can be warmed.", nameof(key));
        }
    }
}
