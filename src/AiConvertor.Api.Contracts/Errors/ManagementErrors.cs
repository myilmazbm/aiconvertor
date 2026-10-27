using AiConvertor.Core.Errors;

namespace AiConvertor.Api.Contracts.Errors;

/// <summary>
/// <c>/v1</c> yönetim API'sinin hata kataloğu (FR-20.8, K-015; ERR-6xx–8xx). Problem gövdesinin <c>code</c> alanı
/// bu kodlardandır. Kaynakta "ERR-nnn" dize sabitleri yalnız katalog dosyalarında geçer (ErrorCodeUsageTests);
/// yayımlanan katalog docs/hata-kodlari.md "Yönetim API'si kodları" tablosudur ve bu listeyle birebir eşleşir.
/// </summary>
/// <remarks>
/// Yayımlanmış bir kodun anlamı ve HTTP durumu değişmez; kod silinmez, yalnız emekli olarak işaretlenir.
/// Bu kodlar hata şablonu anahtarı olamaz: şablonlar yalnız veri düzleminin yanıtlarına uygulanır.
/// </remarks>
public static class ManagementErrors
{
    // ERR-6xx: istek ve kaynak
    public static ErrorDefinition InternalError { get; } = new("ERR-600", 500, "An unexpected error occurred.");

    public static ErrorDefinition InvalidRequest { get; } =
        new("ERR-601", 400, "The request body is not valid JSON or does not match the schema.");

    public static ErrorDefinition ValidationFailed { get; } = new("ERR-602", 422, "The resource is not valid.");

    public static ErrorDefinition NotFound { get; } = new("ERR-603", 404, "The resource was not found.");

    public static ErrorDefinition AlreadyExists { get; } = new("ERR-604", 409, "The resource already exists.");

    public static ErrorDefinition PreconditionFailed { get; } =
        new("ERR-605", 412, "The resource has changed; the entity tag does not match.");

    public static ErrorDefinition PreconditionRequired { get; } =
        new("ERR-606", 428, "A strong entity tag in If-Match is required.");

    public static ErrorDefinition UnsupportedMediaType { get; } =
        new("ERR-607", 415, "The request content type must be application/json.");

    public static ErrorDefinition PayloadTooLarge { get; } = new("ERR-608", 413, "The request body is too large.");

    public static ErrorDefinition InUse { get; } = new("ERR-609", 409, "The resource is in use.");

    public static ErrorDefinition MethodNotAllowed { get; } =
        new("ERR-610", 405, "The method is not allowed for this resource.");

    public static ErrorDefinition LogStoreUnavailable { get; } =
        new("ERR-611", 503, "The log store is unavailable or busy.");

    // K-036 (d) 7M2-3 ve (g) 2026-10-17 eki (log_search_timeout): log ve audit aramasının süre bütçesi aşımı. Retry-After
    // yazılmaz; aynı isteği yinelemek yine bütçeyi aşar, istemci aralığı ya da sorguyu daraltır.
    public static ErrorDefinition SearchTimeout { get; } =
        new("ERR-612", 503, "The search did not complete within its time budget.");

    // ERR-7xx: kimlik ve yetki
    public static ErrorDefinition Unauthenticated { get; } =
        new("ERR-701", 401, "Authentication is required or the credentials are not valid.");

    public static ErrorDefinition Forbidden { get; } =
        new("ERR-702", 403, "The caller's role does not permit this operation.");

    public static ErrorDefinition TooManyAttempts { get; } =
        new("ERR-703", 429, "Too many sign-in attempts; try again later.");

    // ERR-8xx: dağıtım, içe aktarma ve test isteği
    public static ErrorDefinition DeploymentInvalid { get; } =
        new("ERR-801", 422, "The deployment is not valid for the environment.");

    public static ErrorDefinition RevisionConflict { get; } =
        new("ERR-802", 409, "The environment revision changed; the deployment was not applied.");

    public static ErrorDefinition NotDeployed { get; } =
        new("ERR-803", 409, "The proxy is not deployed to the environment.");

    public static ErrorDefinition ApiDescriptionInvalid { get; } =
        new("ERR-804", 422, "The API description is not valid.");

    public static ErrorDefinition ApiDescriptionBlocked { get; } =
        new("ERR-805", 422, "The API description URL is blocked by the Outbound Guard.");

    public static ErrorDefinition ApiDescriptionUnavailable { get; } =
        new("ERR-806", 502, "The API description could not be retrieved.");

    public static ErrorDefinition ProxyVersionConflict { get; } =
        new("ERR-807", 409, "The proxy draft changed; the deployment was not applied.");

    // Test isteği (T-M8-05, K-037 (h)): hedef ortamın erişim adresidir. Backend'in her durum kodu 200 yanıtın içindedir;
    // bu kodlar yalnız isteğin gönderilemediğini bildirir.
    public static ErrorDefinition NoAccessAddress { get; } = new("ERR-808", 409, "The environment has no access address.");

    public static ErrorDefinition TestRequestBlocked { get; } =
        new("ERR-809", 422, "The test request target is blocked by the Outbound Guard.");

    public static ErrorDefinition TestRequestFailed { get; } =
        new("ERR-810", 502, "The test request could not be sent to the environment.");

    public static ErrorDefinition TestRequestTimedOut { get; } = new("ERR-811", 504, "The test request timed out.");

    // T-M9d-10 (G-3): süreç başına 8 test isteği yuvası doluysa istek gönderilmez ve audit yazılmaz; Retry-After 1 sn.
    public static ErrorDefinition TestRequestBusy { get; } =
        new("ERR-812", 503, "Too many test requests are in progress.");

    // T-M9e-04 (4G-6): süreç başına 2 içe aktarma yuvası doluysa kaynak çekilmez ve audit yazılmaz; Retry-After 1 sn.
    public static ErrorDefinition ImportBusy { get; } = new("ERR-813", 503, "Too many imports are in progress.");

    // Statik başlatıcılar metin sırasıyla çalışır; All yukarıdaki tanımlardan sonra gelmelidir.
    /// <summary>Tüm tanımlar, kod sırasıyla.</summary>
    public static IReadOnlyList<ErrorDefinition> All { get; } =
    [
        InternalError,
        InvalidRequest,
        ValidationFailed,
        NotFound,
        AlreadyExists,
        PreconditionFailed,
        PreconditionRequired,
        UnsupportedMediaType,
        PayloadTooLarge,
        InUse,
        MethodNotAllowed,
        LogStoreUnavailable,
        SearchTimeout,
        Unauthenticated,
        Forbidden,
        TooManyAttempts,
        DeploymentInvalid,
        RevisionConflict,
        NotDeployed,
        ApiDescriptionInvalid,
        ApiDescriptionBlocked,
        ApiDescriptionUnavailable,
        ProxyVersionConflict,
        NoAccessAddress,
        TestRequestBlocked,
        TestRequestFailed,
        TestRequestTimedOut,
        TestRequestBusy,
        ImportBusy,
    ];
}
