namespace AiConvertor.Api.Contracts.Common;

/// <summary>
/// Liste yanıtlarının zarfı. Sayfalama gerektiğinde <c>next</c> alanı eklenir; bu, aynı ana sürümde kırıcı olmayan
/// bir eklemedir (docs/yonetim-api.md "Uyumluluk").
/// </summary>
public sealed record ResourceList<T>
{
    public required IReadOnlyList<T> Items { get; init; }
}
