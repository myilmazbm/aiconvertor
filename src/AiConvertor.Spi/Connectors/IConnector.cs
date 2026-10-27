using System.Collections.ObjectModel;

namespace AiConvertor.Spi.Connectors;

/// <summary><see cref="IConnector.InvokeAsync"/>'e verilen istek.</summary>
/// <remarks>
/// Özellikler ve yük secret taşıyabildiği için record değil sealed sınıftır: <c>ToString</c> yalnız tip adını yazar.
/// İsteğe bağlı yeni <c>init</c> özelliği sonradan Minor artışla eklenebilir.
/// </remarks>
public sealed class ConnectorRequest
{
    private readonly IReadOnlyDictionary<string, string> _properties = ReadOnlyDictionary<string, string>.Empty;

    /// <summary>Konektöre özgü işlem adı.</summary>
    public required string Operation { get; init; }

    /// <summary>İşlemin parametreleri. Atanmazsa ya da null atanırsa boş, salt okunur bir sözlüktür.</summary>
    public IReadOnlyDictionary<string, string> Properties
    {
        get => _properties;
        init => _properties = value ?? ReadOnlyDictionary<string, string>.Empty;
    }

    /// <summary>İşlemin yükü. Yalnız çağrı süresince geçerlidir; konektör onu çağrıdan sonra saklamaz.</summary>
    public ReadOnlyMemory<byte> Payload { get; init; }
}

/// <summary><see cref="IConnector.InvokeAsync"/> sonucu.</summary>
public sealed class ConnectorResponse
{
    /// <summary>İşlem başarılı mı.</summary>
    public required bool Succeeded { get; init; }

    /// <summary>Hedefin döndürdüğü yük; yoksa boş.</summary>
    public ReadOnlyMemory<byte> Payload { get; init; }

    /// <summary>Başarısızlığın sabit, makine okunur kodu; istekten ya da hedeften değer içermez. Başarıda null.</summary>
    public string? ErrorCode { get; init; }
}

/// <summary>
/// Yapılandırılmış bir konektör örneği (MR-10, FR-7). Bağlantı adresi ve secret'lar örneğe özgüdür; aynı türün birden
/// çok örneği farklı yapılandırmayla yan yana bulunabilir.
/// </summary>
/// <remarks>
/// Akışlar, alarm aksiyonları ve log hedefleri aynı sözleşmeyi kullanır. Konektörün giden ağ çağrıları Outbound
/// Guard'dan geçmelidir (MR-15); zorlanması 1.x konektör çerçevesindedir. Hata ya da zaman aşımı yalnız o çağrıyı
/// etkiler (MR-10). Konektör secret'ları ve yükü loglara ya da istisna mesajlarına yazmaz.
/// </remarks>
public interface IConnector
{
    /// <summary>Bu örneğin konektör türünün adı (ör. <c>http</c>).</summary>
    string Type { get; }

    /// <summary>İşlemi yürütür.</summary>
    ValueTask<ConnectorResponse> InvokeAsync(ConnectorRequest request, CancellationToken cancellationToken);
}
