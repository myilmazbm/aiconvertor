using System.Text.Json;
using System.Text.Json.Serialization;

namespace AiConvertor.Agent.State;

/// <summary>
/// <c>identity.bin</c>'in kaynak üretici bağlamı; yalnız kimlik belgesini taşır. Bilinmeyen alan yok sayılır
/// (<see cref="JsonUnmappedMemberHandling.Skip"/>): aynı ana sürümün (<c>format_version</c> 1) sonraki bir Agent'ının
/// eklediği alan dosyayı okunamaz yapmaz (5M-9). Diğer kurallar katıdır: yinelenen anahtar, eksik zorunlu alan, yanlış
/// tip, izinsiz null, yorum ve sondaki virgül reddedilir. Ana sürüm <see cref="AgentIdentity.FromDocument"/>'ta denetlenir.
/// Null alanlar yazılmaz.
/// </summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Skip,
    ReadCommentHandling = JsonCommentHandling.Disallow,
    AllowTrailingCommas = false,
    MaxDepth = 8,
    RespectNullableAnnotations = true,
    AllowDuplicateProperties = false,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = false)]
[JsonSerializable(typeof(AgentIdentityDocument))]
internal sealed partial class AgentJsonContext : JsonSerializerContext;

/// <summary>
/// <c>identity.bin</c>'in düz metni. <c>private_key_pkcs8</c> özel anahtarın base64 yazımıdır; dosya bütünüyle zarf
/// şifreli olduğu için diskte düz metin olarak bulunmaz. <c>format_version</c> her yazımda <see cref="AgentIdentity.FormatVersion"/>
/// olarak yazılır; M6c öncesi dosyada yoktur ve 1 sayılır.
/// </summary>
internal sealed record AgentIdentityDocument
{
    public int? FormatVersion { get; init; }

    public required string WorkerId { get; init; }

    public required string Environment { get; init; }

    public required byte[] PrivateKeyPkcs8 { get; init; }

    public required string CertificatePem { get; init; }

    public required string CaCertificatePem { get; init; }

    public required DateTimeOffset NotAfter { get; init; }

    public required string EnrollmentTokenId { get; init; }

    public DateTimeOffset? RevokedAt { get; init; }
}
