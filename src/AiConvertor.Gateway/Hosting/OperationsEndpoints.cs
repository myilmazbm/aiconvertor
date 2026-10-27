using System.Buffers;
using System.Text.Json;
using AiConvertor.Core.Errors;
using AiConvertor.Core.Metrics;
using AiConvertor.Gateway.Forwarding;
using AiConvertor.Gateway.Snapshots;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Gateway.Hosting;

/// <summary>
/// İşletim dinleyicisinin salt okunur uçları: <c>GET /health/live</c>, <c>GET /health/ready</c> (MR-5, MR-14) ve
/// <c>GET /metrics</c> (MR-11; Worker uygulamasının metrikleri, Prometheus metin biçimi). Hazırlık yalnız geçerli bir
/// snapshot etkinken verilir. Başka uç yoktur; trafik rotaları bu dinleyicide iletilmez.
/// </summary>
internal sealed class OperationsEndpoints
{
    private const string LivePath = "/health/live";
    private const string ReadyPath = "/health/ready";
    private const string MetricsPath = "/metrics";

    // Gövde küçük ve sabit biçimlidir; bu boyut ek büyütme gerektirmez.
    private const int ReadyBufferSize = 64;

    // Kazıma başına bir ayırma; tampon gerekirse büyür.
    private const int MetricsBufferSize = 16 * 1024;

    private static readonly byte[] LiveBody = "{\"status\":\"live\"}"u8.ToArray();
    private static readonly byte[] NotReadyBody = "{\"status\":\"not_ready\"}"u8.ToArray();

    // Durum yanıtı zamanla değişir; ara bellek ya da proxy eski bir hazırlık yanıtını sunmasın.
    private static readonly Func<object, Task> AddNoStore = static state =>
    {
        ((HttpResponse)state).Headers.CacheControl = "no-store";
        return Task.CompletedTask;
    };

    private readonly IGatewayStatus _status;
    private readonly PrometheusExporter _exporter;

    public OperationsEndpoints(IGatewayStatus status, PrometheusExporter exporter)
    {
        ArgumentNullException.ThrowIfNull(status);
        ArgumentNullException.ThrowIfNull(exporter);
        _status = status;
        _exporter = exporter;
    }

    public Task InvokeAsync(HttpContext httpContext)
    {
        ArgumentNullException.ThrowIfNull(httpContext);

        var request = httpContext.Request;
        var response = httpContext.Response;

        // GatewayErrorWriter yanıt başlıklarını temizler; başlık, yanıt başlarken eklendiği için her yanıtta bulunur.
        response.OnStarting(AddNoStore, response);

        var path = request.Path.Value;
        var isLive = string.Equals(path, LivePath, StringComparison.Ordinal);
        var isMetrics = string.Equals(path, MetricsPath, StringComparison.Ordinal);
        if (!isLive && !isMetrics && !string.Equals(path, ReadyPath, StringComparison.Ordinal))
        {
            return WriteErrorAsync(httpContext, GatewayErrors.RouteNotFound, allow: null);
        }

        // Metot adları büyük/küçük harfe duyarlıdır (RFC 9110 §9.1); rota tablosu da ordinal karşılaştırır.
        if (!string.Equals(request.Method, HttpMethods.Get, StringComparison.Ordinal))
        {
            return WriteErrorAsync(httpContext, GatewayErrors.MethodNotAllowed, HttpMethods.Get);
        }

        if (isLive)
        {
            return WriteAsync(response, StatusCodes.Status200OK, LiveBody);
        }

        if (isMetrics)
        {
            return WriteMetricsAsync(response, httpContext.RequestAborted);
        }

        return _status.CurrentRevision is { } revision
            ? WriteAsync(response, StatusCodes.Status200OK, ReadyBody(revision))
            : WriteAsync(response, StatusCodes.Status503ServiceUnavailable, NotReadyBody);
    }

    // Eşzamanlı kazımalar sırayı iş parçacığı tutmadan bekler (PrometheusExporter.WriteToAsync, 7G-3).
    private async Task WriteMetricsAsync(HttpResponse response, CancellationToken cancellationToken)
    {
        var buffer = new ArrayBufferWriter<byte>(MetricsBufferSize);
        await _exporter.WriteToAsync(buffer, cancellationToken);
        await WriteAsync(response, StatusCodes.Status200OK, buffer.WrittenMemory, PrometheusExporter.ContentType);
    }

    private static Task WriteErrorAsync(HttpContext httpContext, ErrorDefinition error, string? allow) =>
        GatewayErrorWriter.WriteAsync(httpContext, error,
            CorrelationId.GetOrCreate(httpContext.Request.Headers[CorrelationId.HeaderName]), allow);

    private static Task WriteAsync(HttpResponse response, int status, ReadOnlyMemory<byte> body,
        string contentType = GatewayErrorWriter.ContentType)
    {
        response.StatusCode = status;
        response.ContentType = contentType;
        response.ContentLength = body.Length;
        return response.Body.WriteAsync(body).AsTask();
    }

    private static ReadOnlyMemory<byte> ReadyBody(long revision)
    {
        var buffer = new ArrayBufferWriter<byte>(ReadyBufferSize);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("status", "ready");
            writer.WriteNumber("revision", revision);
            writer.WriteEndObject();
        }

        return buffer.WrittenMemory;
    }
}
