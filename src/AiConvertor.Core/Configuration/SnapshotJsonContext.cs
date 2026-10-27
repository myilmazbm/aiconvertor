using System.Text.Json;
using System.Text.Json.Serialization;

namespace AiConvertor.Core.Configuration;

// Katı okuma kuralları: bilinmeyen alan, null (nullable olmayan alanda), yinelenen anahtar, yorum ve sondaki
// virgül reddedilir. Okuyucu ayarları SnapshotSerializer'ın ön taramasıyla aynı olmalıdır; aksi hâlde ön tarama
// ile tam deserileştirme aynı belgeye farklı karar verir.
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    ReadCommentHandling = JsonCommentHandling.Disallow,
    AllowTrailingCommas = false,
    MaxDepth = SnapshotSerializer.MaxDepth,
    RespectNullableAnnotations = true,
    AllowDuplicateProperties = false,
    WriteIndented = false)]
[JsonSerializable(typeof(ConfigSnapshot))]

// Parçalar (SnapshotSerializer.Fragments.cs): snapshot'takiyle aynı meta veri, dolayısıyla aynı kurallar ve baytlar.
[JsonSerializable(typeof(EnvironmentDefinition))]
[JsonSerializable(typeof(ApiProxy))]
[JsonSerializable(typeof(IReadOnlyDictionary<string, ErrorTemplate>))]
[JsonSerializable(typeof(IReadOnlyList<PolicyDefinition>))]
internal sealed partial class SnapshotJsonContext : JsonSerializerContext;
