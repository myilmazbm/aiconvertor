using AiConvertor.Core.Configuration;

namespace AiConvertor.Core.Sync;

/// <summary>
/// Kontrol düzlemi ile Agent arasındaki iç senkron protokolünün (<c>/internal/sync/v1</c>) yolları, sınırları, süreleri
/// ve medya türleri (docs/senkron-protokolu.md, K-004, K-023).
/// </summary>
public static class SyncProtocol
{
    public const string BasePath = "/internal/sync/v1";
    public const string CaPath = BasePath + "/ca";
    public const string EnrollPath = BasePath + "/enroll";
    public const string RenewPath = BasePath + "/renew";
    public const string EventsPath = BasePath + "/events";
    public const string PollPath = BasePath + "/poll";
    public const string SnapshotPath = BasePath + "/snapshot";
    public const string ReportPath = BasePath + "/report";
    public const string CountersPath = BasePath + "/counters";
    public const string IdentityPath = BasePath + "/identity";

    /// <summary>
    /// Trafik logu gönderimi (K-036 (b)): Agent'ın <see cref="TrafficLogBatch"/> gövdesini gönderdiği iç uç. Senkron
    /// protokolünden ayrı sürümlenir; öneki <see cref="BasePath"/> değildir.
    /// </summary>
    public const string LogsBatchPath = "/internal/logs/v1/batch";

    /// <summary>
    /// Olay akışı ve uzun yoklama isteğinde Worker'ın bildiği kimlik neslini taşıyan sorgu parametresinin adı.
    /// </summary>
    public const string IdentitySinceKey = "identity_since";

    /// <summary>
    /// Olay akışı ve uzun yoklama isteğinde Worker'ın bildiği son izleme oturumunu (<c>tracing_id</c>) taşıyan sorgu
    /// parametresinin adı (K-036 (e)).
    /// </summary>
    public const string TracingIdKey = "tracing_id";

    /// <summary>
    /// Bir izleme oturumunun en uzun kalan süresi (sn); Worker daha büyük <c>tracing_seconds</c>'ı buna indirir.
    /// <see cref="TracingDuration"/> ile aynıdır.
    /// </summary>
    public const int MaxTracingSeconds = 300;

    /// <summary>Olay akışında bir satırın en büyük boyutu (bayt, 64 KiB; K-004).</summary>
    public const int MaxEventLineBytes = 65_536;

    /// <summary>
    /// <c>enroll</c>, <c>renew</c> ve <c>report</c> istek gövdeleri ile <c>enroll</c>, <c>renew</c> ve hata yanıt
    /// gövdelerinin en büyük boyutu (bayt). Olay satırı sınırından ayrıdır; sayaç ucu kendi sınırını kullanır
    /// (<see cref="MaxCounterBodyBytes"/>).
    /// </summary>
    public const int MaxJsonBodyBytes = 65_536;

    /// <summary><c>counters</c> isteğinin ve yanıtının en büyük gövdesi (bayt, 1 MiB; K-024).</summary>
    public const int MaxCounterBodyBytes = 1_048_576;

    /// <summary>
    /// İç protokolde sınırlı okunan bir JSON gövdesinin genel üst sınırı (bayt, 1 MiB). Uçların kendi sınırları
    /// (<see cref="MaxJsonBodyBytes"/>, <see cref="MaxCounterBodyBytes"/>) bunu aşamaz; kimlik kümesi bu yoldan okunmaz.
    /// </summary>
    public const int MaxInternalBodyBytes = 1_048_576;

    /// <summary>Açılmış kimlik kümesi JSON'unun en büyük boyutu (bayt, 16 MiB).</summary>
    public const int MaxIdentitySetBytes = 16_777_216;

    /// <summary>
    /// Sıkıştırılmış kimlik kümesinin en büyük boyutu (bayt). Pay, <see cref="MaxCompressedSnapshotBytes"/>'taki gibi
    /// sıkıştırılamayan geçerli bir kümenin gzip ile biraz büyümesi içindir.
    /// </summary>
    public const long MaxCompressedIdentitySetBytes = MaxIdentitySetBytes + 65_536L;

    /// <summary>Bir <see cref="CounterReport"/>'un en çok giriş sayısı.</summary>
    public const int MaxCounterEntriesPerReport = 1_024;

    /// <summary>Sayaç kapsamının ve bölümünün en büyük uzunluğu (karakter).</summary>
    public const int MaxCounterKeyLength = 256;

    /// <summary>Bir girişin en büyük artışı.</summary>
    public const long MaxCounterDelta = 1_000_000_000;

    /// <summary>Pencerenin en büyük uzunluğu (sn, 31 gün).</summary>
    public const long MaxCounterWindowSeconds = 2_678_400;

    /// <summary>Sayaç epoch'unun uzunluğu (küçük harf hex karakter).</summary>
    public const int CounterEpochLength = 32;

    /// <summary><see cref="LogsBatchPath"/> isteğinin en büyük gövdesi (bayt, 1 MiB; K-036 (b)).</summary>
    public const int MaxLogBatchBodyBytes = 1_048_576;

    /// <summary>Bir <see cref="TrafficLogBatch"/>'in en çok kayıt sayısı.</summary>
    public const int MaxLogRecordsPerBatch = 500;

    /// <summary>Trafik logu kaydındaki yolun en büyük uzunluğu (karakter); Gateway daha uzun yolu keser (K-036 (c)).</summary>
    public const int MaxLogPathLength = 2_048;

    /// <summary>Trafik logu kaydındaki HTTP metodunun en büyük uzunluğu (karakter); Gateway daha uzununu keser.</summary>
    public const int MaxLogMethodLength = 32;

    /// <summary>Bir izleme kaydının (<see cref="TraceMessage"/>) en çok span sayısı (K-036 (e)).</summary>
    public const int MaxTraceSpans = 128;

    /// <summary><c>ca</c> yanıt gövdesinin (PEM) en büyük boyutu (bayt).</summary>
    public const int MaxCaCertificateBytes = 8_192;

    /// <summary>Sertifika imzalama isteğinin (PEM) en büyük boyutu (bayt).</summary>
    public const int MaxCsrPemBytes = 8_192;

    /// <summary>
    /// Sıkıştırılmış snapshot'ın en büyük boyutu (bayt). Sıkıştırılamayan geçerli bir snapshot'ı gzip biraz büyütür;
    /// 64 KiB'lık pay bunun içindir. Agent hem indirmede hem yerel dosyada uygular.
    /// </summary>
    public const long MaxCompressedSnapshotBytes = SnapshotSerializer.MaxSnapshotBytes + 65_536L;

    /// <summary>Olay akışında kalp atışı aralığı.</summary>
    public static readonly TimeSpan HeartbeatInterval = TimeSpan.FromSeconds(15);

    /// <summary>Bir olay akışı isteğinin en uzun süresi; sonra sunucu akışı normal biçimde tamamlar.</summary>
    public static readonly TimeSpan EventStreamMaxDuration = TimeSpan.FromMinutes(5);

    /// <summary>Uzun yoklamanın (long-poll) bekleme süresi.</summary>
    public static readonly TimeSpan PollTimeout = TimeSpan.FromSeconds(30);

    /// <summary>Agent'ın rapor aralığı; yapılandırılamaz.</summary>
    public static readonly TimeSpan ReportInterval = TimeSpan.FromSeconds(5);

    /// <summary>Son rapordan bu süre geçen Worker Degraded görünür.</summary>
    public static readonly TimeSpan DegradedAfter = TimeSpan.FromSeconds(15);

    /// <summary>Agent'ın sayaç turu aralığı; yapılandırılamaz.</summary>
    public static readonly TimeSpan CounterExchangeInterval = TimeSpan.FromSeconds(5);

    /// <summary>CP'de Worker başına kabul edilen iki <c>counters</c> gönderimi arasındaki en kısa süre.</summary>
    public static readonly TimeSpan CounterMergeMinInterval = TimeSpan.FromSeconds(1);

    /// <summary>Bekleyen sayaç verisi bu süre onaylanmazsa Worker alarm üretir (3 × tur aralığı).</summary>
    public static readonly TimeSpan CounterMergeStaleAfter = TimeSpan.FromSeconds(15);

    /// <summary>Bir pencerenin başlangıcının CP saatine göre en çok bu kadar ileride olabilmesi.</summary>
    public static readonly TimeSpan CounterClockSkewAllowance = TimeSpan.FromDays(1);

    /// <summary>Bir girişin <c>expires_at</c>'inin CP saatine göre en uzak değeri.</summary>
    public static readonly TimeSpan MaxCounterExpiry = TimeSpan.FromDays(32);

    /// <summary>
    /// CP'de (ortam, Worker, epoch) imlecinin saklanma süresi; <see cref="MaxCounterExpiry"/>'den kısa olamaz. Daha kısa
    /// saklama, yanıtı kaybolup uzun bölünmeden sonra yeniden gönderilen bir gönderimi ikinci kez uygulatırdı.
    /// </summary>
    public static readonly TimeSpan CounterCursorRetention = TimeSpan.FromDays(33);

    /// <summary>
    /// Agent'ın log gönderim turu aralığı: eksik batch, <c>idle</c> ve ret sonrası bekleme (K-036 (b)); yapılandırılamaz.
    /// </summary>
    public static readonly TimeSpan LogSendInterval = TimeSpan.FromSeconds(1);

    /// <summary>CP'nin kabul ettiği en eski kayıt: <c>at</c> CP saatinden en çok bu kadar geride olabilir.</summary>
    public static readonly TimeSpan MaxLogRecordAge = TimeSpan.FromDays(7);

    /// <summary>CP'nin kabul ettiği en ileri kayıt: <c>at</c> CP saatinden en çok bu kadar ileride olabilir.</summary>
    public static readonly TimeSpan MaxLogClockSkew = TimeSpan.FromDays(1);

    /// <summary>Bir izleme oturumunun süresi (5 dk; FR-11.5, K-036 (e)); <see cref="MaxTracingSeconds"/> ile aynıdır.</summary>
    public static readonly TimeSpan TracingDuration = TimeSpan.FromSeconds(MaxTracingSeconds);

    /// <summary>Worker iş yükü sertifikasının ömrü.</summary>
    public static readonly TimeSpan WorkerCertificateLifetime = TimeSpan.FromHours(24);

    /// <summary>
    /// Süresi dolmuş Worker sertifikasının yalnız <c>renew</c> için kabul edildiği süre (K-023 eki, grace renew):
    /// <c>now − NotAfter</c> en çok bu kadar olabilir. Agent ve kontrol düzlemi aynı sabiti kullanır.
    /// </summary>
    public static readonly TimeSpan RenewGracePeriod = TimeSpan.FromDays(7);

    /// <summary>Kayıt token'ı ömrünün üst sınırı (saniye). Yönetim API'sindeki üst sınır bundan türetilir.</summary>
    public const int EnrollmentTokenMaxLifetimeSeconds = 900;

    /// <summary>Kayıt token'ı ömrünün üst sınırı; <see cref="EnrollmentTokenMaxLifetimeSeconds"/> ile aynıdır.</summary>
    public static readonly TimeSpan EnrollmentTokenMaxLifetime = TimeSpan.FromSeconds(EnrollmentTokenMaxLifetimeSeconds);

    public const string NdjsonMediaType = "application/x-ndjson";
    public const string PemMediaType = "application/x-pem-file";
}
