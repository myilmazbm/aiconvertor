namespace AiConvertor.Core.Configuration;

/// <summary>Bir hata şablonu: yanıt içerik tipi ve gövde (FR-4.6). Doğrulaması T-M2-04'tedir.</summary>
public sealed record ErrorTemplate
{
    private const string DefaultContentType = "application/json";

    private readonly string _contentType = DefaultContentType;

    /// <summary>Şablonda izinli içerik tipleri. Statiktir; JSON'a girmez.</summary>
    public static IReadOnlyList<string> AllowedContentTypes { get; } =
        ["application/json", "application/problem+json", "text/plain", "text/html", "application/xml", "text/xml"];

    public string ContentType
    {
        get => _contentType;
        init => _contentType = value ?? DefaultContentType;
    }

    public required string Body { get; init; }
}
