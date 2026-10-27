using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Documents;

/// <summary>
/// Kontrol düzleminin depodaki belge türleri ve belge sürümleri (docs/depolama.md "Belge schema_version kuralı").
/// CP'nin kendi belgeleri <see cref="CurrentVersion"/> ile; snapshot parçası taşıyan belgeler (<c>environment</c>,
/// <c>proxy</c>, <c>settings</c>) <c>SnapshotSerializer.CurrentSchemaVersion</c> ile yazılır.
/// </summary>
internal static partial class DocumentKinds
{
    /// <summary>Sistem belgeleri (ör. anahtar denetimi, iç CA, sayaç bölümü anahtarı); ortamı <c>""</c>'dir.</summary>
    public const string System = "system";

    /// <summary>İç CA belgesinin (<see cref="InternalCaDocument"/>) <see cref="System"/> türündeki id'si.</summary>
    public const string InternalCaId = "internal-ca";

    /// <summary>
    /// Sayaç bölümü anahtarı belgesinin (<see cref="CounterPartitionKeyDocument"/>) <see cref="System"/> türündeki id'si
    /// (K-027).
    /// </summary>
    public const string CounterPartitionKeyId = "counter-partition-key";

    /// <summary>Yerel kullanıcılar (<see cref="UserDocument"/>); ortamı <c>""</c>'dir.</summary>
    public const string User = "user";

    /// <summary>Oturum ve API token'ları (<see cref="TokenDocument"/>); ortamı <c>""</c>'dir.</summary>
    public const string Token = "token";

    /// <summary>
    /// Ortam tanımları; ortamı <c>""</c>, id ortam adıdır. JSON <c>SerializeEnvironment</c> çıktısıdır; sürüm
    /// <c>SnapshotSerializer.CurrentSchemaVersion</c>'dır.
    /// </summary>
    public const string Environment = "environment";

    /// <summary>Ortamın enkarnasyon kaydı (<see cref="EnvironmentMetaDocument"/>); ortamı <c>""</c>, id ortam adıdır.</summary>
    public const string EnvironmentMeta = "environment_meta";

    /// <summary>
    /// Sistem geneli ayarlar; ortamı <c>""</c>, id <see cref="ErrorMessagesId"/> ya da <see cref="GlobalPoliciesId"/>'dir.
    /// Sürüm <c>SnapshotSerializer.CurrentSchemaVersion</c>'dır.
    /// </summary>
    public const string Settings = "settings";

    /// <summary>Sistem geneli hata şablonu sözlüğü (<c>SerializeErrorTemplates</c> çıktısı).</summary>
    public const string ErrorMessagesId = "error_messages";

    /// <summary>Global politika listesi (<c>SerializePolicies</c> çıktısı).</summary>
    public const string GlobalPoliciesId = "global_policies";

    /// <summary>
    /// Değişkenler (<see cref="VariableDocument"/>); ortamı <c>""</c> (global) ya da ortam adı, id değişken adıdır.
    /// Sürüm <see cref="CurrentVersion"/>'dır. Ortam silme yalnız ortamın belgelerini siler.
    /// </summary>
    public const string Variable = "variable";

    /// <summary>
    /// Proxy taslakları; ortamı <c>""</c>, id proxy kimliğidir. JSON <c>SerializeProxy</c> çıktısıdır; sürüm
    /// <c>SnapshotSerializer.CurrentSchemaVersion</c>'dır. Taslak ortamdan bağımsızdır.
    /// </summary>
    public const string Proxy = "proxy";

    /// <summary>
    /// Dağıtım kayıtları (<see cref="DeploymentDocument"/>); ortamı ortam adı, id proxy kimliğidir. Kaydı olan ortam ve
    /// proxy taslağı silinemez.
    /// </summary>
    public const string Deployment = "deployment";

    /// <summary>
    /// Worker kayıt defteri (<see cref="WorkerDocument"/>); ortamı Worker'ın ortamı, id Worker kimliğidir (32 küçük harf
    /// hex). İptal belgenin silinmesidir (K-023).
    /// </summary>
    public const string Worker = "worker";

    /// <summary>
    /// Worker kayıt token'ları (<see cref="EnrollmentTokenDocument"/>); ortamı <c>""</c>, id token kimliğidir (16 küçük
    /// harf hex). Token'ın ortamı belgenin <c>environment</c> alanındadır; ortam silinince o ortamın token'ları da silinir.
    /// </summary>
    public const string EnrollmentToken = "enrollment_token";

    /// <summary>
    /// Ortamın kimlik nesli (<see cref="IdentityMetaDocument"/>); ortamı ortam adı, id <see cref="IdentityMetaId"/>. Ortam
    /// silinse de korunur ve silmede 1 artar (K-021 emsali, K-028 (a)).
    /// </summary>
    public const string IdentityMeta = "identity_meta";

    /// <summary><see cref="IdentityMeta"/> belgesinin id'si.</summary>
    public const string IdentityMetaId = "identity";

    /// <summary>
    /// Ortamın ES256 imza anahtarları (<see cref="SigningKeyDocument"/>); ortamı ortam adı, id <c>kid</c>. Ortamda en çok
    /// iki belge (etkin ve bir önceki) vardır; ortam silme belgeleri de siler.
    /// </summary>
    public const string SigningKey = "signing_key";

    /// <summary>
    /// Tüketiciler (<see cref="ConsumerDocument"/>); ortamı <c>""</c>, id tüketici id'sidir. Tüketici ortamlar üstüdür ve
    /// ortam silmede silinmez (K-028 (b)).
    /// </summary>
    public const string Consumer = "consumer";

    /// <summary>Kurulumdaki tüketici sayısı (<see cref="ConsumerMetaDocument"/>); ortamı <c>""</c>, id <see cref="ConsumerMetaId"/>.</summary>
    public const string ConsumerMeta = "consumer_meta";

    /// <summary><see cref="ConsumerMeta"/> belgesinin id'si.</summary>
    public const string ConsumerMetaId = "consumers";

    /// <summary>
    /// Bir tüketicinin bir ortamdaki kimlik bilgileri (<see cref="CredentialSetDocument"/>); ortamı ortam adı, id tüketici
    /// id'sidir. Son kimlik bilgisi silinince, tüketici silinince ve ortam silinince belge silinir.
    /// </summary>
    public const string CredentialSet = "credential_set";

    /// <summary>
    /// Bir proxy'nin bir ortamdaki anahtarı (<see cref="ProxyKeyDocument"/>); ortamı ortam adı, id proxy kimliğidir (K-034
    /// (b)). Proxy silinince bütün ortamlardaki, ortam silinince o ortamdaki belgeler aynı işlemde silinir.
    /// </summary>
    public const string ProxyKey = "proxy_key";

    /// <summary>
    /// Ortamın izleme oturumu (<see cref="TracingDocument"/>); ortamı ortam adı, id <see cref="TracingSessionId"/>
    /// (K-036 (e)). Ortam silinse de korunur: oturum kapanır ve <c>tracing_id</c> 1 artar (K-021 emsali).
    /// </summary>
    public const string Tracing = "tracing";

    /// <summary><see cref="Tracing"/> belgesinin id'si.</summary>
    public const string TracingSessionId = "session";

    /// <summary>CP'nin kendi belgelerinin yazılan sürümü.</summary>
    public const int CurrentVersion = 1;

    /// <summary>
    /// Okunan belgenin sürümü <paramref name="expected"/> değilse Error log yazar ve <see cref="InvalidOperationException"/>
    /// fırlatır (fail-closed; istekte 500 ERR-600). Log ve mesaj belge içeriğini taşımaz.
    /// </summary>
    public static void EnsureSchemaVersion(StoredDocument document, int expected, ILogger logger)
    {
        ArgumentNullException.ThrowIfNull(document);
        ArgumentNullException.ThrowIfNull(logger);
        if (document.SchemaVersion == expected)
        {
            return;
        }

        LogUnsupportedSchemaVersion(logger, document.Kind, document.Id, document.SchemaVersion);
        throw new InvalidOperationException("The stored document has an unsupported schema version.");
    }

    [LoggerMessage(Level = LogLevel.Error,
        Message = "Stored document {Kind}/{Id} has unsupported schema version {SchemaVersion}.")]
    private static partial void LogUnsupportedSchemaVersion(ILogger logger, string kind, string id, int schemaVersion);
}
