using System.Net.Http.Headers;
using Microsoft.Net.Http.Headers;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>Backend yanıtının akış sınıfı (FR-2.8, K-042 (j)).</summary>
internal enum ResponseStreamClass
{
    /// <summary>Olağan yanıt.</summary>
    None,

    /// <summary>Server-Sent Events: <c>Content-Type: text/event-stream</c>.</summary>
    EventStream,

    /// <summary>İndirme: <c>Content-Disposition: attachment</c>.</summary>
    Attachment,
}

/// <summary>
/// Yanıtı backend'in içerik başlıklarından sınıflandırır. Başlıklar çözümlenmeden okunur: bozuk başlık istemciye olduğu
/// gibi gider. Çok satırlı ya da bozuk başlık <see cref="ResponseStreamClass.None"/>'dır. İstek yolundadır; ayırma yapmaz.
/// </summary>
internal static class ResponseStreamClassifier
{
    public static ResponseStreamClass Classify(HttpContentHeaders headers)
    {
        ArgumentNullException.ThrowIfNull(headers);
        var values = headers.NonValidated;
        return HasToken(values, HeaderNames.ContentType, "text/event-stream") ? ResponseStreamClass.EventStream
            : HasToken(values, HeaderNames.ContentDisposition, "attachment") ? ResponseStreamClass.Attachment
            : ResponseStreamClass.None;
    }

    // Belirteç ilk ';'ye kadardır; parametreler sınıfı değiştirmez.
    private static bool HasToken(HttpHeadersNonValidated headers, string name, string token)
    {
        if (!headers.TryGetValues(name, out var values) || values.Count != 1)
        {
            return false;
        }

        var value = values.ToString().AsSpan();
        var end = value.IndexOf(';');
        return (end < 0 ? value : value[..end]).Trim().Equals(token, StringComparison.OrdinalIgnoreCase);
    }
}
