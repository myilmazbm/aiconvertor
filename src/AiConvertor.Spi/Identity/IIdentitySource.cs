using System.Collections.ObjectModel;

namespace AiConvertor.Spi.Identity;

/// <summary>Kimlik kaynağına sunulan kimlik bilgisi.</summary>
/// <remarks>
/// Secret taşıdığı için record değil sealed sınıftır; <see cref="ToString"/> yalnız <see cref="Scheme"/>'i yazar.
/// </remarks>
public sealed class IdentityCredential
{
    /// <param name="scheme">Kimlik bilgisinin şeması (ör. <c>basic</c>).</param>
    /// <param name="identifier">Kullanıcı ya da istemci tanıtıcısı.</param>
    /// <param name="secret">Parola ya da secret.</param>
    /// <exception cref="ArgumentNullException"><paramref name="scheme"/> ya da <paramref name="identifier"/> null.</exception>
    public IdentityCredential(string scheme, string identifier, ReadOnlyMemory<char> secret)
    {
        ArgumentNullException.ThrowIfNull(scheme);
        ArgumentNullException.ThrowIfNull(identifier);
        Scheme = scheme;
        Identifier = identifier;
        Secret = secret;
    }

    /// <summary>Kimlik bilgisinin şeması.</summary>
    public string Scheme { get; }

    /// <summary>Kullanıcı ya da istemci tanıtıcısı.</summary>
    public string Identifier { get; }

    /// <summary>
    /// Secret. Yalnız çağrı süresince geçerlidir; kaynak onu saklamaz, loga yazmaz ve
    /// <c>CryptographicOperations.FixedTimeEquals</c> ile karşılaştırır.
    /// </summary>
    public ReadOnlyMemory<char> Secret { get; }

    /// <summary>Yalnız <see cref="Scheme"/>'i döndürür; tanıtıcı ve secret metne düşmez (MR-11).</summary>
    public override string ToString() => Scheme;
}

/// <summary><see cref="IIdentitySource.AuthenticateAsync"/> sonucu.</summary>
public sealed class IdentitySourceResult
{
    private IdentitySourceResult(bool succeeded, string? subjectId, IReadOnlyDictionary<string, IReadOnlyList<string>> attributes)
    {
        Succeeded = succeeded;
        SubjectId = subjectId;
        Attributes = attributes;
    }

    /// <summary>Başarısız doğrulama; her erişimde aynı örnektir.</summary>
    public static IdentitySourceResult Failed { get; } =
        new(false, null, ReadOnlyDictionary<string, IReadOnlyList<string>>.Empty);

    /// <summary>Doğrulama başarılı mı.</summary>
    public bool Succeeded { get; }

    /// <summary>Doğrulanan öznenin kimliği; başarısızlıkta null.</summary>
    public string? SubjectId { get; }

    /// <summary>
    /// Öznenin nitelikleri; bir nitelik birden çok değer taşıyabilir (ör. <c>memberOf</c>). Anahtarlar ordinal
    /// karşılaştırılır.
    /// </summary>
    public IReadOnlyDictionary<string, IReadOnlyList<string>> Attributes { get; }

    /// <summary>
    /// Başarılı sonuç kurar. Sözlük ve her değer listesi kopyalanır; çağıranın sözlüğü ya da listeleri sonradan değişse de
    /// sonuç değişmez. Değer sırası ve boş değer listeleri korunur.
    /// </summary>
    /// <param name="subjectId">Doğrulanan öznenin kimliği; boş olamaz.</param>
    /// <param name="attributes">Öznenin nitelikleri; null boş sözlük demektir.</param>
    /// <exception cref="ArgumentException">
    /// <paramref name="subjectId"/> null ya da boş; ya da <paramref name="attributes"/>'ta null değer listesi ya da
    /// listede null öğe var.
    /// </exception>
    public static IdentitySourceResult Success(
        string subjectId, IReadOnlyDictionary<string, IReadOnlyList<string>>? attributes = null)
    {
        // Null da ArgumentNullException değil ArgumentException'dır: sözleşme iki durumu tek hata türüyle tanımlar.
        if (string.IsNullOrEmpty(subjectId))
        {
            throw new ArgumentException("Subject identifier must be a non-empty string.", nameof(subjectId));
        }

        return new IdentitySourceResult(true, subjectId, CopyAttributes(attributes));
    }

    private static IReadOnlyDictionary<string, IReadOnlyList<string>> CopyAttributes(
        IReadOnlyDictionary<string, IReadOnlyList<string>>? attributes)
    {
        if (attributes is null || attributes.Count == 0)
        {
            return ReadOnlyDictionary<string, IReadOnlyList<string>>.Empty;
        }

        // Kaynağın karşılaştırıcısı devralınmaz: sözleşme anahtarları her zaman ordinal karşılaştırır.
        var copy = new Dictionary<string, IReadOnlyList<string>>(attributes.Count, StringComparer.Ordinal);
        foreach (var (key, values) in attributes)
        {
            if (values is null)
            {
                throw InvalidAttributes();
            }

            // Liste diziye kopyalanıp sarılır; sonuç çağıranın listesine bağlı kalmaz ve diziye çevrilip değiştirilemez.
            var items = new string[values.Count];
            for (var i = 0; i < items.Length; i++)
            {
                items[i] = values[i] ?? throw InvalidAttributes();
            }

            copy.Add(key, Array.AsReadOnly(items));
        }

        return new ReadOnlyDictionary<string, IReadOnlyList<string>>(copy);
    }

    // Mesaj sabittir: nitelik anahtarları ve değerleri kimlik verisi ya da secret taşıyabilir (MR-11).
    private static ArgumentException InvalidAttributes() =>
        new("Attribute values must be non-null lists of non-null strings.", "attributes");
}

/// <summary>
/// Yapılandırılmış bir kimlik kaynağı örneği (MR-10; ör. bir LDAP dizini). Bağlantı ve bind ayarları örneğe özgüdür.
/// </summary>
/// <remarks>
/// Kimlik doğrulama politikaları bunu çağırır. Uygulamalar secret'ı <c>CryptographicOperations.FixedTimeEquals</c> ile
/// karşılaştırır. Secret, tanıtıcı ve dış sistemin yanıtı loglara ya da istisna mesajlarına yazılmaz. Dış sisteme giden
/// çağrılar Outbound Guard'dan geçer (MR-15).
/// </remarks>
public interface IIdentitySource
{
    /// <summary>Bu örneğin kimlik kaynağı türünün adı (ör. <c>ldap</c>).</summary>
    string Type { get; }

    /// <summary>Kimlik bilgisini doğrular. Geçersiz kimlik bilgisi istisna değil <see cref="IdentitySourceResult.Failed"/>'dır.</summary>
    ValueTask<IdentitySourceResult> AuthenticateAsync(IdentityCredential credential, CancellationToken cancellationToken);
}
