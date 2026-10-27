using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text;
using System.Text.Json;

namespace AiConvertor.Core.Errors;

/// <summary>Şablon değişkenlerine uygulanan kaçış; içerik tipinden türetilir (docs/hata-kodlari.md "Hata şablonları").</summary>
public enum ErrorTemplateEncoding
{
    /// <summary>Kaçış yok (<c>text/plain</c>).</summary>
    None = 0,

    /// <summary>JSON dize içeriği kaçışı, tırnaksız.</summary>
    Json = 1,

    /// <summary>HTML/XML karakter başvuruları.</summary>
    Markup = 2,
}

/// <summary>Bir hata yanıtının şablona giren istek değerleri. Zaman dışarıdan verilir; motor saati okumaz.</summary>
/// <param name="Path">Sorgusuz istek yolu (Kestrel'in çözdüğü yol).</param>
/// <param name="ApiId">Rota yoksa boş dize.</param>
/// <param name="ApiName">Rota yoksa boş dize.</param>
public readonly record struct ErrorTemplateValues(
    string CorrelationId, string Method, string Path, string ApiId, string ApiName, DateTimeOffset UtcNow);

/// <summary>
/// Bir kez ayrıştırılmış, değişmez hata şablonu (FR-4.6): düz metin ve <c>#{...}</c> değişken parçaları.
/// </summary>
public sealed class CompiledErrorTemplate
{
    // Mesajlar sabittir ve gövdeden parça içermez: şablon gövdesi loga ya da deploy yanıtına taşınmasın.
    private const string ContentTypeMessage = "Content type is not allowed for error templates.";
    private const string UnclosedMessage = "Template variable is not closed with '}'.";
    private const string UnknownMessage =
        "Template variable must be one of the supported names, in lower case and without spaces; " +
        "write ##{ for a literal #{.";
    private const string MissingCodeMessage = "Template must contain #{error.code}.";
    private const string ErrorCodeVariable = "error.code";

    // Değişken tablosu tek yerdedir (docs/hata-kodlari.md "Hata şablonları"). Sayı ve tarih kültürden bağımsızdır.
    private static readonly Dictionary<string, Func<ErrorDefinition, ErrorTemplateValues, string>> Variables =
        new(StringComparer.Ordinal)
        {
            [ErrorCodeVariable] = (error, _) => error.Code,
            ["error.status"] = (error, _) => error.Status.ToString(CultureInfo.InvariantCulture),
            ["error.message"] = (error, _) => error.Message,
            ["request.method"] = (_, values) => values.Method,
            ["request.path"] = (_, values) => values.Path,
            ["api.id"] = (_, values) => values.ApiId,
            ["api.name"] = (_, values) => values.ApiName,
            ["correlation_id"] = (_, values) => values.CorrelationId,
            ["time.utc"] = (_, values) =>
                values.UtcNow.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
        };

    private readonly Segment[] _segments;

    private CompiledErrorTemplate(string contentType, ErrorTemplateEncoding encoding, Segment[] segments)
    {
        ContentType = contentType + "; charset=utf-8";
        Encoding = encoding;
        _segments = segments;
    }

    /// <summary>Yanıtın <c>Content-Type</c> değeri: <c>&lt;içerik tipi&gt;; charset=utf-8</c>.</summary>
    public string ContentType { get; }

    public ErrorTemplateEncoding Encoding { get; }

    /// <summary>
    /// Gövdeyi ayrıştırır. İçerik tipi izinli listede değilse, sözdizimi bozuksa ya da gövde <c>#{error.code}</c>
    /// içermiyorsa (K-015) false ve sabit bir mesaj döner.
    /// </summary>
    public static bool TryParse(
        string body,
        string contentType,
        [NotNullWhen(true)] out CompiledErrorTemplate? template,
        [NotNullWhen(false)] out string? error)
    {
        ArgumentNullException.ThrowIfNull(body);
        template = null;
        if (EncodingOf(contentType) is not { } encoding)
        {
            error = ContentTypeMessage;
            return false;
        }

        var segments = new List<Segment>();
        var literal = new StringBuilder();
        var hasCode = false;
        var i = 0;
        while (i < body.Length)
        {
            var rest = body.AsSpan(i);
            if (rest.StartsWith("##{", StringComparison.Ordinal))
            {
                literal.Append("#{");
                i += 3;
            }
            else if (rest.StartsWith("#{", StringComparison.Ordinal))
            {
                var close = body.IndexOf('}', i + 2);
                var name = close < 0 ? "" : body[(i + 2)..close];
                if (!Variables.TryGetValue(name, out var value))
                {
                    error = close < 0 ? UnclosedMessage : UnknownMessage;
                    return false;
                }

                Flush(segments, literal);
                segments.Add(new Segment("", value));
                hasCode |= name == ErrorCodeVariable;
                i = close + 1;
            }
            else
            {
                literal.Append(body[i++]);
            }
        }

        if (!hasCode)
        {
            error = MissingCodeMessage;
            return false;
        }

        Flush(segments, literal);
        template = new CompiledErrorTemplate(contentType, encoding, [.. segments]);
        error = null;
        return true;
    }

    /// <summary>Gövdeyi üretir. Yalnız hata yolunda çağrılır; değerler içerik tipine göre kaçışlanır.</summary>
    public string Render(ErrorDefinition error, in ErrorTemplateValues values)
    {
        ArgumentNullException.ThrowIfNull(error);
        var builder = new StringBuilder();
        foreach (var segment in _segments)
        {
            builder.Append(segment.Value is null ? segment.Text : Encode(segment.Value(error, values) ?? ""));
        }

        return builder.ToString();
    }

    /// <summary>İzinli içerik tipinin kaçışı; eşleşme ordinal ve parametresizdir. İzinsiz tipte null.</summary>
    internal static ErrorTemplateEncoding? EncodingOf(string? contentType) => contentType switch
    {
        "application/json" or "application/problem+json" => ErrorTemplateEncoding.Json,
        "text/html" or "application/xml" or "text/xml" => ErrorTemplateEncoding.Markup,
        "text/plain" => ErrorTemplateEncoding.None,
        _ => null,
    };

    private static void Flush(List<Segment> segments, StringBuilder literal)
    {
        if (literal.Length > 0)
        {
            segments.Add(new Segment(literal.ToString(), null));
            literal.Clear();
        }
    }

    // Düz metin parçaları kaçışlanmaz; yalnız değerler. '&' önce değiştirilir: üretilen başvurular yeniden
    // kaçışlanmasın.
    private string Encode(string value) => Encoding switch
    {
        ErrorTemplateEncoding.Json => JsonEncodedText.Encode(value).Value,
        ErrorTemplateEncoding.Markup => value
            .Replace("&", "&amp;", StringComparison.Ordinal)
            .Replace("<", "&lt;", StringComparison.Ordinal)
            .Replace(">", "&gt;", StringComparison.Ordinal)
            .Replace("\"", "&quot;", StringComparison.Ordinal)
            .Replace("'", "&#39;", StringComparison.Ordinal),
        _ => value,
    };

    // Value null ise parça düz metindir.
    private readonly record struct Segment(string Text, Func<ErrorDefinition, ErrorTemplateValues, string>? Value);
}
