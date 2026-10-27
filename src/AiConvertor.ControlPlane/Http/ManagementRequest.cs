using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using AiConvertor.Api.Contracts.Common;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.Api.Contracts.Problems;
using AiConvertor.Core.Configuration;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;
using Microsoft.Net.Http.Headers;

namespace AiConvertor.ControlPlane.Http;

/// <summary>
/// <c>/v1</c> istek gövdesi okuma kuralları (docs/yonetim-api.md "Genel kurallar"): <c>application/json</c> medya tipi,
/// boyut sınırı ve katı DTO okuması. Hatalar <see cref="ManagementProblemException"/>'dır. Yol ve sorgu parametreleri
/// uçlarda dize olarak alınıp elle ayrıştırılır; Minimal API'nin tip bağlaması kullanılmaz.
/// </summary>
internal static class ManagementRequest
{
    internal const string InvalidJsonMessage = "The value does not match the schema.";

    private const string JsonMediaType = "application/json";
    private const string Utf8Charset = "utf-8";
    private const string RootPath = "$";

    // Uzunluğu bilinmeyen (chunked) gövde için başlangıç tamponu; gerektikçe sınıra kadar büyür.
    private const int InitialBufferSize = 16 * 1024;

    /// <summary>
    /// Gövdeyi okur. Medya tipi <c>application/json</c> değilse (tek izinli parametre <c>charset=utf-8</c>; başlık yoksa
    /// da) 415 ERR-607, gövde <paramref name="maxBytes"/>'ı aşarsa 413 ERR-608 verir; tam sınır kabul edilir. Kestrel
    /// sınırının <see cref="BadHttpRequestException"/>'ı istisna ara katmanında 413 ERR-608'dir.
    /// </summary>
    public static async Task<byte[]> ReadBodyAsync(HttpContext context,
        int maxBytes = ManagementRequestLimits.DefaultBodyBytes)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentOutOfRangeException.ThrowIfNegative(maxBytes);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(maxBytes, Array.MaxLength);

        var request = context.Request;
        if (!IsJsonContentType(request.Headers.ContentType))
        {
            throw new ManagementProblemException(ManagementErrors.UnsupportedMediaType);
        }

        if (request.ContentLength > maxBytes)
        {
            throw new ManagementProblemException(ManagementErrors.PayloadTooLarge);
        }

        // Bir fazla baytlık yer, sınırı aşan gövdeyi ve gövdenin sonunu ayırt eder.
        var buffer = new byte[request.ContentLength is { } length
            ? (int)length + 1
            : Math.Min(InitialBufferSize, maxBytes + 1)];
        var total = 0;
        while (true)
        {
            if (total == buffer.Length)
            {
                Array.Resize(ref buffer, (int)Math.Min(2L * buffer.Length, maxBytes + 1L));
            }

            var read = await request.Body.ReadAsync(buffer.AsMemory(total), context.RequestAborted);
            if (read == 0)
            {
                break;
            }

            total += read;
            if (total > maxBytes)
            {
                throw new ManagementProblemException(ManagementErrors.PayloadTooLarge);
            }
        }

        return total == buffer.Length ? buffer : buffer.AsSpan(0, total).ToArray();
    }

    /// <summary>
    /// Gövdeyi <paramref name="typeInfo"/> ile katı okur. <see cref="JsonException"/> ya da <c>null</c> gövde 400
    /// ERR-601'dir; <c>errors[0]</c> istisnanın yolunu (yoksa <c>$</c>) taşır, istisna mesajını taşımaz.
    /// </summary>
    public static async Task<T> ReadDtoAsync<T>(HttpContext context, JsonTypeInfo<T> typeInfo,
        int maxBytes = ManagementRequestLimits.DefaultBodyBytes)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(typeInfo);
        var body = await ReadBodyAsync(context, maxBytes);
        T? value;
        try
        {
            value = JsonSerializer.Deserialize(body, typeInfo);
        }
        catch (JsonException ex)
        {
            throw SchemaMismatch(ex.Path);
        }

        return value ?? throw SchemaMismatch(null);
    }

    /// <summary>
    /// Snapshot biçimli gövdede Core okuyucusunun <c>invalid_json</c> hatası: 400 ERR-601; hata olduğu gibi
    /// <c>errors[0]</c> olur.
    /// </summary>
    public static ManagementProblemException InvalidJson(ConfigError error)
    {
        ArgumentNullException.ThrowIfNull(error);
        return new ManagementProblemException(ManagementErrors.InvalidRequest,
            [new ProblemError { Path = error.Path, Code = error.Code, Message = error.Message }]);
    }

    private static ManagementProblemException SchemaMismatch(string? path) => InvalidJson(
        new ConfigError(string.IsNullOrEmpty(path) ? RootPath : path, ConfigErrorCodes.InvalidJson, InvalidJsonMessage));

    private static bool IsJsonContentType(StringValues values)
    {
        if (values.Count != 1 || !MediaTypeHeaderValue.TryParse(values[0], out var mediaType)
            || !mediaType.MediaType.Equals(JsonMediaType, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var parameters = mediaType.Parameters;
        return parameters.Count == 0
            || (parameters.Count == 1
                && parameters[0].Name.Equals("charset", StringComparison.OrdinalIgnoreCase)
                && HeaderUtilities.RemoveQuotes(parameters[0].Value).Equals(Utf8Charset, StringComparison.OrdinalIgnoreCase));
    }
}
