using System.Diagnostics.Metrics;
using AiConvertor.ControlPlane.Hosting;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.ControlPlane.Http;

/// <summary>
/// Hattın ilk adımı: her yanıta yeni bir korelasyon kimliği (<c>X-Correlation-ID</c>, 32 küçük hex) ve <c>/v1</c>
/// yanıtlarına <c>Cache-Control: no-store</c> yazar. Gelen korelasyon başlığı kullanılmaz; kimlik yalnız sunucuda
/// üretilir (docs/yonetim-api.md "Genel kurallar"). Yanıtı başlarken sınıfıyla <see cref="ResponsesName"/>'e sayar
/// (MR-11): istemci yanıtı görmeden sayaç artmıştır; başlamadan kesilen bağlantının yanıtı yoktur ve sayılmaz.
/// </summary>
internal sealed class CorrelationMiddleware
{
    internal const string HeaderName = "X-Correlation-ID";
    internal const string NoStore = "no-store";
    internal const string ResponsesName = "aiconvertor.controlplane.management.responses";
    internal const string StatusClassTag = "status_class";

    private static readonly PathString ManagementPrefix = new("/v1");
    private static readonly object ItemKey = new();

    // Sınıf başına tek etiket örneği: sayım ayırma yapmaz. Dizin durum kodunun yüzler basamağı eksi 2'dir.
    private static readonly KeyValuePair<string, object?>[] StatusClasses =
        [new(StatusClassTag, "2xx"), new(StatusClassTag, "3xx"), new(StatusClassTag, "4xx"), new(StatusClassTag, "5xx")];

    private readonly RequestDelegate _next;
    private readonly Counter<long> _responses;
    private readonly Func<object, Task> _countResponse;

    public CorrelationMiddleware(RequestDelegate next, IMeterFactory meterFactory)
    {
        ArgumentNullException.ThrowIfNull(meterFactory);
        _next = next;
        _responses = meterFactory.Create(ControlPlaneMeter.Name).CreateCounter<long>(ResponsesName, "{response}",
            "Responses of the management listener, by status class (2xx, 3xx, 4xx or 5xx).");
        _countResponse = state =>
        {
            var index = ((HttpResponse)state).StatusCode / 100 - 2;
            if ((uint)index < (uint)StatusClasses.Length)
            {
                _responses.Add(1, StatusClasses[index]);
            }

            return Task.CompletedTask;
        };
    }

    public Task InvokeAsync(HttpContext context)
    {
        GetOrCreate(context);
        if (IsManagementPath(context.Request.Path))
        {
            context.Response.Headers.CacheControl = NoStore;
        }

        // Hata ara katmanının Clear'ı geri çağrıyı silmez; durum kodu başlıklar gönderilirken kesindir.
        context.Response.OnStarting(_countResponse, context.Response);
        return _next(context);
    }

    /// <summary>
    /// İsteğin korelasyon kimliğini döndürür; yoksa üretir, isteğe bağlar ve yanıt başlığına yazar. Hata yazıcısı ara
    /// katman dışında (birim testleri) da aynı kimliği başlıkla gövdeye yazar.
    /// </summary>
    internal static string GetOrCreate(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.Items.TryGetValue(ItemKey, out var existing) && existing is string id)
        {
            return id;
        }

        id = Guid.NewGuid().ToString("N");
        context.Items[ItemKey] = id;
        context.Response.Headers[HeaderName] = id;
        return id;
    }

    /// <summary>Yol <c>/v1</c> segmentiyle başlıyorsa true; routing gibi büyük/küçük harfe duyarsızdır (ordinal).</summary>
    internal static bool IsManagementPath(PathString path) =>
        path.StartsWithSegments(ManagementPrefix, StringComparison.OrdinalIgnoreCase);
}
