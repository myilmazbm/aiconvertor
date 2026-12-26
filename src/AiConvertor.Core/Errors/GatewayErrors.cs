namespace AiConvertor.Core.Errors;

/// <summary>
/// Veri düzlemi hata kataloğu (FR-20.8, K-015). Kaynakta "ERR-nnn" dize sabitleri yalnız bu dosyada geçer
/// (ErrorCodeUsageTests); yayımlanan katalog docs/hata-kodlari.md'dir ve bu listeyle birebir eşleşir.
/// </summary>
/// <remarks>
/// Yayımlanmış bir kodun anlamı ve HTTP durumu değişmez; kod silinmez, yalnız emekli olarak işaretlenir.
/// ERR-403 yetkilendirme reddi (HTTP 403, FR-10.10 ACL) için ayrılmıştır ve henüz tanımlanmaz.
/// </remarks>
public static class GatewayErrors
{
    // ERR-1xx: istek ve yönlendirme
    public static ErrorDefinition RouteNotFound { get; } = new("ERR-101", 404, "Route not found.");

    public static ErrorDefinition MethodNotAllowed { get; } = new("ERR-102", 405, "Method not allowed.");

    public static ErrorDefinition RequestBodyTooLarge { get; } = new("ERR-103", 413, "Request body too large.");

    public static ErrorDefinition BadRequest { get; } = new("ERR-104", 400, "Bad request.");

    public static ErrorDefinition UnsupportedContentEncoding { get; } =
        new("ERR-105", 415, "Unsupported content encoding.");

    public static ErrorDefinition SoapOperationNotFound { get; } = new("ERR-106", 404, "SOAP operation not found.");

    public static ErrorDefinition UnsupportedSoapContentType { get; } =
        new("ERR-107", 415, "Unsupported SOAP content type.");

    // ERR-2xx: trafik politikaları
    public static ErrorDefinition ClientAddressDenied { get; } = new("ERR-201", 403, "Client address not allowed.");

    public static ErrorDefinition RateLimitExceeded { get; } = new("ERR-202", 429, "Rate limit exceeded.");

    public static ErrorDefinition QuotaExceeded { get; } = new("ERR-203", 429, "Quota exceeded.");

    public static ErrorDefinition ConcurrencyLimitExceeded { get; } =
        new("ERR-204", 429, "Too many concurrent requests.");

    // ERR-3xx: upstream ve iletim
    public static ErrorDefinition UpstreamUnavailable { get; } = new("ERR-301", 502, "Upstream connection failed.");

    public static ErrorDefinition UpstreamTimeout { get; } = new("ERR-302", 504, "Upstream timed out.");

    public static ErrorDefinition OutboundBlocked { get; } = new("ERR-303", 502, "Outbound destination blocked.");

    public static ErrorDefinition UpstreamMtlsFailed { get; } = new("ERR-304", 502, "Upstream mTLS connection failed.");

    public static ErrorDefinition NoAvailableTarget { get; } = new("ERR-305", 503, "No upstream target is available.");

    public static ErrorDefinition UpstreamConcurrencyLimitExceeded { get; } =
        new("ERR-306", 503, "Upstream concurrency limit reached.");

    public static ErrorDefinition UpstreamConnectionWaitTimeout { get; } =
        new("ERR-307", 503, "Upstream connection wait timed out.");

    // ERR-4xx: kimlik ve yetki politikaları
    public static ErrorDefinition AuthenticationRequired { get; } = new("ERR-401", 401, "Authentication required.");

    public static ErrorDefinition InvalidCredentials { get; } = new("ERR-402", 401, "Invalid credentials.");

    public static ErrorDefinition InvalidAccessToken { get; } = new("ERR-404", 401, "Invalid access token.");

    public static ErrorDefinition ClientCertificateRequired { get; } =
        new("ERR-405", 401, "Client certificate required.");

    public static ErrorDefinition InvalidClientCertificate { get; } =
        new("ERR-406", 401, "Invalid client certificate.");

    public static ErrorDefinition TokenNotVerified { get; } = new("ERR-407", 401, "Token could not be verified.");

    // ERR-5xx: sistem
    public static ErrorDefinition InternalError { get; } = new("ERR-500", 500, "Internal gateway error.");

    public static ErrorDefinition NotReady { get; } = new("ERR-501", 503, "Gateway is not ready.");

    // Statik başlatıcılar metin sırasıyla çalışır; All yukarıdaki tanımlardan sonra gelmelidir.
    /// <summary>Tüm tanımlar, kod sırasıyla.</summary>
    public static IReadOnlyList<ErrorDefinition> All { get; } =
    [
        RouteNotFound,
        MethodNotAllowed,
        RequestBodyTooLarge,
        BadRequest,
        UnsupportedContentEncoding,
        SoapOperationNotFound,
        UnsupportedSoapContentType,
        ClientAddressDenied,
        RateLimitExceeded,
        QuotaExceeded,
        ConcurrencyLimitExceeded,
        UpstreamUnavailable,
        UpstreamTimeout,
        OutboundBlocked,
        UpstreamMtlsFailed,
        NoAvailableTarget,
        UpstreamConcurrencyLimitExceeded,
        UpstreamConnectionWaitTimeout,
        AuthenticationRequired,
        InvalidCredentials,
        InvalidAccessToken,
        ClientCertificateRequired,
        InvalidClientCertificate,
        TokenNotVerified,
        InternalError,
        NotReady,
    ];
}
