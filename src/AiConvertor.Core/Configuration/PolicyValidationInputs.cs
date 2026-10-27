using System.Collections.ObjectModel;

namespace AiConvertor.Core.Configuration;

/// <summary>
/// Politika doğrulamasının ortam girdisi (6cM-3, K-020): <see cref="SnapshotCheck.ValidatePolicies"/> çağrı başına bir kez
/// kurar ve bütün doğrulayıcılara aynı örneği verir. Gateway ve kontrol düzlemi onu SPI'nin doğrulama bağlamına
/// (<c>PolicyValidationContext</c>) aynı biçimde eşler.
/// </summary>
/// <remarks>
/// Konumsal değil, <c>init</c> özellikli sealed sınıftır: yeni bir girdi isteğe bağlı özellik olarak eklenir ve
/// <see cref="PolicyConfigValidator"/>'ın imzası değişmez. Salt okunurdur ve bir doğrulama boyunca paylaşılır; doğrulayıcı
/// onu saklamaz ve değiştirmez.
/// </remarks>
public sealed class PolicyValidationInputs
{
    private readonly IReadOnlyDictionary<string, IReadOnlyList<ReadOnlyMemory<byte>>> _truststores =
        ReadOnlyDictionary<string, IReadOnlyList<ReadOnlyMemory<byte>>>.Empty;

    /// <summary>
    /// Ortamın truststore'ları: ad → sertifikaların DER'leri, PEM sırasıyla; adlar ordinal karşılaştırılır
    /// (<see cref="SnapshotCheck.ReadTruststores"/>). Truststore'u olmayan snapshot'ta boştur; null atanırsa boş sözlük olur.
    /// </summary>
    public IReadOnlyDictionary<string, IReadOnlyList<ReadOnlyMemory<byte>>> Truststores
    {
        get => _truststores;
        init => _truststores = value ?? ReadOnlyDictionary<string, IReadOnlyList<ReadOnlyMemory<byte>>>.Empty;
    }
}
