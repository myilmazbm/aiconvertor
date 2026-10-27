namespace AiConvertor.Api.Contracts.TestConsole;

// Test konsolunun isteği (FR-11.4 çekirdeği, K-037 (h); docs/yonetim-api.md "Test isteği"). Başlıklar ve gövde secret
// taşıyabilir; ToString yalnız tip adını yazar, değerler log satırına sızmaz.

/// <summary><c>POST /v1/environments/{environment}/test-requests</c> gövdesi.</summary>
public sealed record TestRequest
{
    public required string Method { get; init; }

    /// <summary>Erişim adresine göre yol; sorgu (<c>?</c> sonrası) serbesttir.</summary>
    public required string Path { get; init; }

    public IReadOnlyList<TestHeader>? Headers { get; init; }

    /// <summary>Gövde metni; UTF-8 olarak gönderilir.</summary>
    public string? Body { get; init; }

    public override string ToString() => nameof(TestRequest);
}

/// <summary>Test isteğinin ya da yanıtının bir başlığı.</summary>
public sealed record TestHeader
{
    public required string Name { get; init; }

    public required string Value { get; init; }

    public override string ToString() => nameof(TestHeader);
}

/// <summary>Backend'in yanıtı: durum kodu (3xx ve 5xx dahil), başlıklar (en çok 100) ve gövdenin öneki.</summary>
public sealed record TestResponse
{
    public required int Status { get; init; }

    public required IReadOnlyList<TestHeader> Headers { get; init; }

    /// <summary>Gövdenin en çok 65 536 baytlık öneki; gövdesiz yanıtta yazılmaz.</summary>
    public string? Body { get; init; }

    /// <summary><see cref="TestBodyEncodings.Text"/> ya da <see cref="TestBodyEncodings.Base64"/>.</summary>
    public required string BodyEncoding { get; init; }

    public required bool BodyTruncated { get; init; }

    public required double DurationMs { get; init; }

    /// <summary>Kontrol düzleminin gönderdiği <c>traceparent</c>'ın trace id'si.</summary>
    public required string TraceId { get; init; }

    public required string Url { get; init; }

    public override string ToString() => nameof(TestResponse);
}

/// <summary><see cref="TestResponse.BodyEncoding"/> değerleri: önek geçerli UTF-8 ise metin, değilse base64.</summary>
public static class TestBodyEncodings
{
    public const string Text = "text";

    public const string Base64 = "base64";
}
