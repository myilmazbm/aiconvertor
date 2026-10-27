using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Json;
using AiConvertor.Core.Errors;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// Veri düzleminin hata yanıtını yazar (FR-20.8, docs/hata-kodlari.md "Hata gövdesi" ve "Hata şablonları"): kodun
/// şablonu varsa onun gövdesini, yoksa standart JSON gövdesini. Yazım iki adımdır: <see cref="Prepare"/> durumu ve
/// başlıkları kurar, <see cref="WriteBodyAsync"/> gövdeyi yazar; hata aşaması (docs/politikalar.md "Hata aşaması") ikisinin
/// arasında çalışır. Yanıt henüz başlamamış olmalıdır; çağıran <see cref="HttpResponse.HasStarted"/>'ı denetler.
/// </summary>
internal static class GatewayErrorWriter
{
    public const string ContentType = "application/json; charset=utf-8";

    // Gövde küçük ve sabit biçimlidir; bu boyut ek büyütme gerektirmez.
    private const int InitialBufferSize = 192;

    private const string ContentPrefix = "Content-";

    // Ek başlıklar yanıtın çerçevesini, gövdenin yorumunu ya da gateway'in kimliğini değiştiremez. Content- önekli her ad
    // (Content-Type, Content-Length, Content-Encoding, Content-Range vb.) ayrıca ayrılmıştır.
    private static readonly string[] ReservedHeaderNames =
    [
        "Transfer-Encoding", "Connection", "Keep-Alive", "Proxy-Connection", "TE", "Trailer", "Upgrade",
        CorrelationId.HeaderName, "X-Content-Type-Options",
    ];

    /// <summary>Şablonsuz yazım; snapshot yokken (503 <c>ERR-501</c>) kullanılır.</summary>
    public static Task WriteAsync(HttpContext httpContext, ErrorDefinition error, string correlationId,
        string? allow = null, int? retryAfterSeconds = null) =>
        WriteAsync(httpContext, error, correlationId, ErrorTemplateSet.Empty, default, allow, retryAfterSeconds);

    /// <summary>
    /// Kodun şablonunu <paramref name="templates"/>'ten seçerek yazar. <paramref name="headers"/> verilen sırayla
    /// yazılır; ayrılmış adlar yok sayılır.
    /// </summary>
    public static Task WriteAsync(HttpContext httpContext, ErrorDefinition error, string correlationId,
        ErrorTemplateSet templates, ErrorTemplateValues values, string? allow = null, int? retryAfterSeconds = null,
        IReadOnlyList<KeyValuePair<string, string>>? headers = null)
    {
        var template = Prepare(httpContext, error, correlationId, templates, allow, retryAfterSeconds, headers);
        return WriteBodyAsync(httpContext, error, correlationId, template, values);
    }

    /// <summary>
    /// Yanıtı temizler; durumu, <c>Content-Type</c>'ı, <c>Allow</c>, <c>Retry-After</c>, ek başlıkları (ayrılmış adlar
    /// yok sayılır), <c>X-Content-Type-Options: nosniff</c> ve korelasyon kimliğini yazar. Gövde yazılmaz; seçilen
    /// şablonu (yoksa null) döndürür. İsteğin gateway bağlamı varsa hata kodunu
    /// <see cref="GatewayRequestContext.ErrorCode"/>'a yazar (trafik logu; tek yazım yeri).
    /// </summary>
    public static CompiledErrorTemplate? Prepare(HttpContext httpContext, ErrorDefinition error, string correlationId,
        ErrorTemplateSet templates, string? allow = null, int? retryAfterSeconds = null,
        IReadOnlyList<KeyValuePair<string, string>>? headers = null)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        ArgumentNullException.ThrowIfNull(error);
        ArgumentNullException.ThrowIfNull(correlationId);
        ArgumentNullException.ThrowIfNull(templates);

        var response = httpContext.Response;
        var template = templates.Find(error.Code);

        // YARP hata yolunda durum kodunu ve backend'den kopyalanmış başlıkları bırakmış olabilir; istemci yalnız
        // gateway'in hata yanıtını görür.
        response.Clear();
        response.StatusCode = error.Status;
        response.ContentType = template?.ContentType ?? ContentType;
        if (allow is not null)
        {
            response.Headers.Allow = allow;
        }

        if (retryAfterSeconds is { } seconds)
        {
            response.Headers.RetryAfter = seconds.ToString(CultureInfo.InvariantCulture);
        }

        foreach (var (name, value) in headers ?? [])
        {
            if (!IsReservedHeader(name))
            {
                response.Headers[name] = value;
            }
        }

        // text/plain şablonunda kaçışsız yansıyan yol, içerik koklayan istemcide HTML sayılmasın.
        response.Headers.XContentTypeOptions = "nosniff";
        response.Headers[CorrelationId.HeaderName] = correlationId;

        // Bütün hata yanıtları buradan geçer (snapshot yokken 503 ERR-501 dahil); son hazırlanan yanıtın kodu kalır.
        // İşletim dinleyicisinde bağlam yoktur.
        if (httpContext.Features.Get<GatewayRequestContext>() is { } context)
        {
            context.ErrorCode = error.Code;
        }

        return template;
    }

    /// <summary>
    /// <see cref="Prepare"/>'in seçtiği şablonun gövdesini, şablon yoksa standart JSON gövdesini <c>Content-Length</c>
    /// ile yazar.
    /// </summary>
    public static Task WriteBodyAsync(HttpContext httpContext, ErrorDefinition error, string correlationId,
        CompiledErrorTemplate? template, ErrorTemplateValues values)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        ArgumentNullException.ThrowIfNull(error);
        ArgumentNullException.ThrowIfNull(correlationId);

        var response = httpContext.Response;
        if (template is not null)
        {
            var rendered = Encoding.UTF8.GetBytes(template.Render(error, values));
            response.ContentLength = rendered.Length;
            return response.Body.WriteAsync(rendered).AsTask();
        }

        var buffer = new ArrayBufferWriter<byte>(InitialBufferSize);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteStartObject("error");
            writer.WriteString("code", error.Code);
            writer.WriteNumber("status", error.Status);
            writer.WriteString("message", error.Message);
            writer.WriteString("correlation_id", correlationId);
            writer.WriteEndObject();
            writer.WriteEndObject();
        }

        // Uzunluk bilindiği için yanıt chunked değil Content-Length ile gider.
        response.ContentLength = buffer.WrittenCount;
        return response.Body.WriteAsync(buffer.WrittenMemory).AsTask();
    }

    /// <summary>
    /// Ret başlıklarında yok sayılan ad (docs/politikalar.md "Ret"): <c>Content-</c> önekli her ad, hop-by-hop ve çerçeve
    /// adları, <c>X-Correlation-ID</c> ve <c>X-Content-Type-Options</c>. Karşılaştırma büyük/küçük harf duyarsız ve
    /// ordinaldir.
    /// </summary>
    public static bool IsReservedHeader(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (name.StartsWith(ContentPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        foreach (var reserved in ReservedHeaderNames)
        {
            if (string.Equals(name, reserved, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
