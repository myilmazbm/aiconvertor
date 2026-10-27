namespace AiConvertor.Console.Api;

/// <summary>
/// Konsolun <c>/v1</c> isteklerinin yöntemi (T-M8-07 Tasarım 1). <c>HttpMethod</c>'a dönüşüm yalnız
/// <see cref="ManagementApiClient"/>'ın içindedir: <c>Console.Api</c>'nin öteki ad alanlarına açık üyeleri HTTP tipi
/// taşımaz (docs/mimari.md §2 "Console modülünün kuralları").
/// </summary>
internal enum ApiMethod
{
    Get,
    Post,
    Put,
    Delete,
}
