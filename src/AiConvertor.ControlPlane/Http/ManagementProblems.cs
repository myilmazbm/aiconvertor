using System.Globalization;
using System.Text.Json;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Problems;
using AiConvertor.Core.Errors;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.ControlPlane.Http;

/// <summary>
/// <c>/v1</c> hata yanıtını yazar: RFC 9457 problem gövdesi (<see cref="ProblemBody"/>, docs/yonetim-api.md
/// "Hata gövdesi"). Durum katalogdakidir; gövde istekten değer taşımaz, yalnız sorgusuz yolu taşır.
/// </summary>
internal static class ManagementProblems
{
    internal const string ContentType = "application/problem+json";
    internal const string TypePrefix = "urn:aiconvertor:error:";

    /// <summary>
    /// Durumu, <c>Content-Type</c>'ı, korelasyon ve <c>no-store</c> başlıklarını, verilmişse yukarı yuvarlanmış saniye
    /// olarak <c>Retry-After</c>'ı ve gövdeyi yazar. Yanıt başlamamış olmalıdır; var olan başlıklar (ör. 405'te
    /// <c>Allow</c>) korunur.
    /// </summary>
    public static Task WriteAsync(HttpContext context, ErrorDefinition error, IReadOnlyList<ProblemError>? errors = null,
        TimeSpan? retryAfter = null)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(error);

        var correlationId = CorrelationMiddleware.GetOrCreate(context);
        var request = context.Request;
        var response = context.Response;
        response.StatusCode = error.Status;
        response.ContentType = ContentType;
        response.Headers[CorrelationMiddleware.HeaderName] = correlationId;
        response.Headers.CacheControl = CorrelationMiddleware.NoStore;
        if (retryAfter is { } delay)
        {
            response.Headers.RetryAfter = RetryAfterSeconds(delay).ToString(CultureInfo.InvariantCulture);
        }

        var body = JsonSerializer.SerializeToUtf8Bytes(
            new ProblemBody
            {
                Type = TypePrefix + error.Code,
                Title = error.Message,
                Status = error.Status,
                Code = error.Code,
                Instance = request.PathBase.Add(request.Path).Value is { Length: > 0 } path ? path : "/",
                CorrelationId = correlationId,
                Errors = errors is { Count: > 0 } ? errors : null,
            },
            ManagementJsonContext.Default.ProblemBody);
        response.ContentLength = body.Length;

        // İstemci kopmuşsa Kestrel yazmayı sessizce bırakır; iptal belirteci hata yolunda ikinci bir istisna üretirdi.
        return response.Body.WriteAsync(body).AsTask();
    }

    /// <summary>Süreyi yukarı yuvarlanmış tam saniyeye çevirir; negatif süre 0'dır.</summary>
    internal static long RetryAfterSeconds(TimeSpan delay) =>
        delay <= TimeSpan.Zero ? 0 : (delay.Ticks + TimeSpan.TicksPerSecond - 1) / TimeSpan.TicksPerSecond;
}

/// <summary>
/// Uçların ve yardımcıların hata yanıtı: istisna ara katmanı onu problem gövdesi olarak yazar ve Error log yazmaz.
/// İstisna <c>await using</c> ile açılmış işlemi commit'siz dispose ettirir; değişiklik ve audit geri alınır. Mesaj
/// katalog mesajıdır.
/// </summary>
internal sealed class ManagementProblemException(
    ErrorDefinition error, IReadOnlyList<ProblemError>? errors = null, TimeSpan? retryAfter = null)
    : Exception((error ?? throw new ArgumentNullException(nameof(error))).Message)
{
    public ErrorDefinition Error { get; } = error;

    public IReadOnlyList<ProblemError>? Errors { get; } = errors;

    public TimeSpan? RetryAfter { get; } = retryAfter;
}
