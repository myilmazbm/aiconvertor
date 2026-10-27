using System.Text.Json;
using System.Text.Json.Serialization;

namespace AiConvertor.Core.Sync;

/// <summary>
/// İç protokol mesajlarının JSON meta verisi (kaynak üretici). <c>Default</c> katıdır ve kontrol düzlemi istekleri onunla
/// okur: bilinmeyen alan, yinelenen anahtar, eksik zorunlu alan, yanlış tip, izinsiz null, yorum ve sondaki virgül
/// reddedilir. Agent yanıtları ve olayları <see cref="Client"/> ile okur; o bilinmeyen alanları yok sayar (K-004, K-022).
/// İkisi de null alanları yazmaz.
/// </summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    ReadCommentHandling = JsonCommentHandling.Disallow,
    AllowTrailingCommas = false,
    MaxDepth = 32,
    RespectNullableAnnotations = true,
    AllowDuplicateProperties = false,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = false)]
[JsonSerializable(typeof(EnrollRequest))]
[JsonSerializable(typeof(EnrollResponse))]
[JsonSerializable(typeof(RenewRequest))]
[JsonSerializable(typeof(RenewResponse))]
[JsonSerializable(typeof(SyncEvent))]
[JsonSerializable(typeof(WorkerReport))]
[JsonSerializable(typeof(SyncError))]
[JsonSerializable(typeof(CounterDelta))]
[JsonSerializable(typeof(CounterReport))]
[JsonSerializable(typeof(CounterTotal))]
[JsonSerializable(typeof(CounterAck))]
[JsonSerializable(typeof(TrafficLogBatch))]
[JsonSerializable(typeof(TrafficLogMessage))]
public sealed partial class SyncJsonContext : JsonSerializerContext
{
    /// <summary>
    /// İstemci bağlamı: bilinmeyen alanları yok sayar (<see cref="JsonUnmappedMemberHandling.Skip"/>); diğer ayarlar
    /// <c>Default</c> ile aynıdır. Önce kontrol düzlemi yükseltildiği için Agent yeni alanları tanımadan okuyabilmelidir.
    /// </summary>
    public static SyncJsonContext Client => ClientHolder.Instance;

    // Kısmi sınıfın statik alanlarının dosyalar arası başlatma sırası tanımsızdır; iç içe tip, Default hazır olduktan
    // sonra ilk erişimde kurulur. Ayarlar Default'tan kopyalanır, böylece iki bağlam ayrışmaz.
    private static class ClientHolder
    {
        internal static readonly SyncJsonContext Instance = new(new JsonSerializerOptions(Default.Options)
        {
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Skip,
        });
    }
}
