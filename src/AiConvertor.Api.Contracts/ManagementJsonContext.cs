using System.Text.Json;
using System.Text.Json.Serialization;
using AiConvertor.Api.Contracts.Audit;
using AiConvertor.Api.Contracts.Auth;
using AiConvertor.Api.Contracts.Common;
using AiConvertor.Api.Contracts.Consumers;
using AiConvertor.Api.Contracts.Deployments;
using AiConvertor.Api.Contracts.Environments;
using AiConvertor.Api.Contracts.Logs;
using AiConvertor.Api.Contracts.Problems;
using AiConvertor.Api.Contracts.Proxies;
using AiConvertor.Api.Contracts.TestConsole;
using AiConvertor.Api.Contracts.Variables;
using AiConvertor.Api.Contracts.Workers;

namespace AiConvertor.Api.Contracts;

/// <summary>
/// <c>/v1</c> DTO'larının JSON meta verisi (kaynak üretici). <see cref="JsonSerializerContext"/>'in <c>Default</c>
/// örneği katıdır ve sunucu istekleri onunla okur: bilinmeyen alan, yinelenen anahtar, eksik zorunlu alan, yanlış tip,
/// izinsiz null, yorum ve sondaki virgül reddedilir. İstemciler yanıtları <see cref="Client"/> ile okur; o bilinmeyen
/// alanları yok sayar (docs/yonetim-api.md "Uyumluluk"). İkisi de null alanları yazmaz.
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
    WriteIndented = false,
    Converters = [typeof(StrictStringListConverter)])]
[JsonSerializable(typeof(ProblemBody))]
[JsonSerializable(typeof(ProblemError))]
[JsonSerializable(typeof(LoginRequest))]
[JsonSerializable(typeof(TokenResponse))]
[JsonSerializable(typeof(PasswordChangeRequest))]
[JsonSerializable(typeof(ApiTokenCreateRequest))]
[JsonSerializable(typeof(ApiTokenCreated))]
[JsonSerializable(typeof(ApiTokenResource))]
[JsonSerializable(typeof(ResourceList<ApiTokenResource>))]
[JsonSerializable(typeof(EnvironmentSummary))]
[JsonSerializable(typeof(ResourceList<EnvironmentSummary>))]
[JsonSerializable(typeof(VariableWrite))]
[JsonSerializable(typeof(VariableResource))]
[JsonSerializable(typeof(ResourceList<VariableResource>))]
[JsonSerializable(typeof(ProxySummary))]
[JsonSerializable(typeof(ResourceList<ProxySummary>))]
[JsonSerializable(typeof(ProxyDeploymentRef))]
[JsonSerializable(typeof(ProxyImportRequest))]
[JsonSerializable(typeof(ImportSource))]
[JsonSerializable(typeof(ProxyImportResult))]
[JsonSerializable(typeof(DeploymentRequest))]
[JsonSerializable(typeof(DeploymentResult))]
[JsonSerializable(typeof(DeploymentWarning))]
[JsonSerializable(typeof(RouteConflictReport))]
[JsonSerializable(typeof(RouteConflict))]
[JsonSerializable(typeof(EnvironmentDeployment))]
[JsonSerializable(typeof(DeployedProxy))]
[JsonSerializable(typeof(RevisionSummary))]
[JsonSerializable(typeof(ResourceList<RevisionSummary>))]
[JsonSerializable(typeof(RevisionKeepRequest))]
[JsonSerializable(typeof(EnrollmentTokenRequest))]
[JsonSerializable(typeof(EnrollmentTokenResponse))]
[JsonSerializable(typeof(WorkerSummary))]
[JsonSerializable(typeof(ResourceList<WorkerSummary>))]
[JsonSerializable(typeof(WorkerDeploymentResult))]
[JsonSerializable(typeof(RevisionWorkerResults))]
[JsonSerializable(typeof(ConsumerCreateRequest))]
[JsonSerializable(typeof(ConsumerSummary))]
[JsonSerializable(typeof(ResourceList<ConsumerSummary>))]
[JsonSerializable(typeof(ConsumerResource))]
[JsonSerializable(typeof(CredentialSummary))]
[JsonSerializable(typeof(CredentialCreateRequest))]
[JsonSerializable(typeof(CredentialCreatedResponse))]
[JsonSerializable(typeof(SigningKeyResource))]
[JsonSerializable(typeof(ResourceList<SigningKeyResource>))]
[JsonSerializable(typeof(ProxyKeyResource))]
[JsonSerializable(typeof(ProxyKeyCreated))]
[JsonSerializable(typeof(ProxyKeyRotateRequest))]
[JsonSerializable(typeof(EnvironmentCertificateList))]
[JsonSerializable(typeof(EnvironmentCertificateEntry))]
[JsonSerializable(typeof(CertificateSummary))]
[JsonSerializable(typeof(TracingStatus))]
[JsonSerializable(typeof(TracingRequest))]
[JsonSerializable(typeof(TrafficLogList))]
[JsonSerializable(typeof(TrafficLogItem))]
[JsonSerializable(typeof(TrafficLogTrace))]
[JsonSerializable(typeof(TrafficLogSpan))]
[JsonSerializable(typeof(AuditList))]
[JsonSerializable(typeof(AuditItem))]
[JsonSerializable(typeof(TestRequest))]
[JsonSerializable(typeof(TestHeader))]
[JsonSerializable(typeof(TestResponse))]
public sealed partial class ManagementJsonContext : JsonSerializerContext
{
    /// <summary>
    /// İstemci bağlamı: bilinmeyen alanları yok sayar (<see cref="JsonUnmappedMemberHandling.Skip"/>); diğer ayarlar
    /// <c>Default</c> ile aynıdır. Console, CLI ve testlerdeki istemci yardımcıları yanıtları bununla okur.
    /// </summary>
    public static ManagementJsonContext Client => ClientHolder.Instance;

    // Kısmi sınıfın statik alanlarının dosyalar arası başlatma sırası tanımsızdır; iç içe tip, Default hazır olduktan
    // sonra ilk erişimde kurulur. Ayarlar Default'tan kopyalanır, böylece iki bağlam ayrışmaz.
    private static class ClientHolder
    {
        internal static readonly ManagementJsonContext Instance = new(new JsonSerializerOptions(Default.Options)
        {
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Skip,
        });
    }
}

/// <summary>
/// Dize listelerinde null ya da dize olmayan öğeyi reddeder. <c>RespectNullableAnnotations</c> yalnız özelliklerin
/// kendisine uygulanır, liste öğelerine uygulanmaz; bu dönüştürücü olmadan <c>["a", null]</c> sessizce okunurdu.
/// </summary>
internal sealed class StrictStringListConverter : JsonConverter<IReadOnlyList<string>>
{
    public override IReadOnlyList<string> Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.StartArray)
        {
            throw new JsonException("The value must be an array of strings.");
        }

        var items = new List<string>();
        while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
        {
            if (reader.TokenType != JsonTokenType.String)
            {
                throw new JsonException("The array items must be strings.");
            }

            items.Add(reader.GetString()!);
        }

        return items.AsReadOnly();
    }

    public override void Write(Utf8JsonWriter writer, IReadOnlyList<string> value, JsonSerializerOptions options)
    {
        writer.WriteStartArray();
        foreach (var item in value)
        {
            writer.WriteStringValue(item);
        }

        writer.WriteEndArray();
    }
}
