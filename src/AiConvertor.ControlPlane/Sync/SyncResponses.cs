using System.Collections.Frozen;
using System.Net;
using System.Text.Json.Serialization.Metadata;
using AiConvertor.Core.Sync;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.ControlPlane.Sync;

/// <summary>
/// İç protokol yanıtlarının yazıcısı ve iç uçların ortak yardımcıları (gövde okuma, uzak adres, ret konusu). Hata gövdesi
/// <c>{"code":"…"}</c>'dir (<see cref="SyncError"/>); durum <see cref="SyncErrorCodes.StatusCodes"/>'tandır. Bütün
/// yanıtlar <c>Cache-Control: no-store</c> taşır.
/// </summary>
internal static class SyncResponses
{
    internal const string JsonMediaType = "application/json";
    internal const string NoStore = "no-store";

    // Her gövdenin başlangıç tamponu; gelen veriyle iki katına çıkarak sınıra kadar büyür.
    private const int InitialBufferBytes = 4096;

    // Gövdeler sabittir; istek başına serileştirilmez.
    private static readonly FrozenDictionary<string, byte[]> ErrorBodies = SyncErrorCodes.All.ToFrozenDictionary(
        code => code,
        code => SyncJson.Write(new SyncError { Code = code }, SyncJsonContext.Default.SyncError),
        StringComparer.Ordinal);

    /// <summary>Hata yanıtını yazar.</summary>
    /// <exception cref="ArgumentException"><paramref name="code"/> <see cref="SyncErrorCodes"/>'ta yok.</exception>
    public static Task WriteErrorAsync(HttpContext context, string code)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (!ErrorBodies.TryGetValue(code, out var body))
        {
            throw new ArgumentException("The code is not an internal protocol error code.", nameof(code));
        }

        return WriteAsync(context, SyncErrorCodes.StatusCodes[code], JsonMediaType, body);
    }

    /// <summary>Değeri girintisiz UTF-8 JSON olarak verilen durumla yazar.</summary>
    public static Task WriteJsonAsync<T>(HttpContext context, int status, T value, JsonTypeInfo<T> typeInfo)
    {
        ArgumentNullException.ThrowIfNull(context);
        return WriteAsync(context, status, JsonMediaType, SyncJson.Write(value, typeInfo));
    }

    /// <summary>Gövdeyi verilen durum ve içerik tipiyle, uzunluğunu bildirerek yazar.</summary>
    internal static Task WriteAsync(HttpContext context, int status, string contentType, byte[] body)
    {
        var response = context.Response;
        response.StatusCode = status;
        response.ContentType = contentType;
        response.ContentLength = body.Length;
        response.Headers.CacheControl = NoStore;
        return response.Body.WriteAsync(body, context.RequestAborted).AsTask();
    }

    /// <summary>
    /// Gövdeyi en çok <paramref name="maxBytes"/> bayt okur. Aşımda reddi <paramref name="rejections"/>'a kaydeder, 413
    /// <c>payload_too_large</c> yazar ve null döner. Yönlendirici bildirilen uzunluğu ve Kestrel sınırını uçtaki değerle
    /// zaten uygular (<see cref="InternalEndpoint.MaxRequestBodyBytes"/>); bu, sınırın işleyicideki karşılığıdır. Tampon
    /// bildirilen uzunluğa göre değil, gelen veriyle büyür (K-023).
    /// </summary>
    internal static async Task<ReadOnlyMemory<byte>?> ReadBodyAsync(HttpContext context, int maxBytes,
        SyncRejections rejections)
    {
        var request = context.Request;

        // Başlangıç tamponu bildirilen uzunluktan bağımsızdır: veri gelmeden büyük tampon ayrılmaz (K-023). Bir fazla
        // baytlık yer, sınırı aşan gövdeyi gövdenin sonundan ayırır.
        var buffer = new byte[Math.Min(InitialBufferBytes, maxBytes) + 1];
        var total = 0;
        int read;
        while ((read = await request.Body.ReadAsync(buffer.AsMemory(total), context.RequestAborted)) > 0)
        {
            total += read;
            if (total > maxBytes)
            {
                rejections.Record(SyncErrorCodes.PayloadTooLarge, context.Connection.RemoteIpAddress, null);
                await WriteErrorAsync(context, SyncErrorCodes.PayloadTooLarge);
                return null;
            }

            if (total == buffer.Length)
            {
                Array.Resize(ref buffer, (int)Math.Min(2L * buffer.Length, maxBytes + 1L));
            }
        }

        return buffer.AsMemory(0, total);
    }

    /// <summary>Uzak IP'nin metni; IPv4'e eşlenmiş IPv6 adresi (çift yığınlı dinleyici) IPv4 yazılır.</summary>
    internal static string? Address(IPAddress? remote) =>
        remote is null ? null
        : remote.IsIPv4MappedToIPv6 ? remote.MapToIPv4().ToString()
        : remote.ToString();

    /// <summary>Ret logunun Worker konusu: <c>worker &lt;ortam&gt;/&lt;id&gt;</c>.</summary>
    internal static string WorkerSubject(string environment, string workerId) => $"worker {environment}/{workerId}";
}
