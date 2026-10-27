using System.Text.Json;
using System.Text.Json.Serialization;

namespace AiConvertor.ControlPlane.Documents;

/// <summary>
/// Kontrol düzleminin depoda sakladığı belge kayıtlarının JSON meta verisi (kaynak üretici). Okuma katıdır: bilinmeyen
/// alan, yinelenen anahtar, eksik zorunlu alan, izinsiz null, yorum ve sondaki virgül reddedilir. Null alanlar yazılmaz.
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
[JsonSerializable(typeof(KeyCheckDocument))]
[JsonSerializable(typeof(InternalCaDocument))]
[JsonSerializable(typeof(CounterPartitionKeyDocument))]
[JsonSerializable(typeof(UserDocument))]
[JsonSerializable(typeof(TokenDocument))]
[JsonSerializable(typeof(EnvironmentMetaDocument))]
[JsonSerializable(typeof(VariableDocument))]
[JsonSerializable(typeof(DeploymentDocument))]
[JsonSerializable(typeof(WorkerDocument))]
[JsonSerializable(typeof(EnrollmentTokenDocument))]
[JsonSerializable(typeof(IdentityMetaDocument))]
[JsonSerializable(typeof(SigningKeyDocument))]
[JsonSerializable(typeof(ConsumerDocument))]
[JsonSerializable(typeof(ConsumerMetaDocument))]
[JsonSerializable(typeof(CredentialSetDocument))]
[JsonSerializable(typeof(ProxyKeyDocument))]
[JsonSerializable(typeof(TracingDocument))]
[JsonSerializable(typeof(IReadOnlyList<RevisionManifestEntry>))]
internal sealed partial class ControlPlaneJsonContext : JsonSerializerContext
{
}
