using AiConvertor.Api.Contracts.Problems;

namespace AiConvertor.Console.Api;

/// <summary>
/// Bir <c>/v1</c> yanıtı (T-M8-07 Tasarım 1). HTTP tipi taşımaz: sayfalar ve bileşenler yanıtı bu tiple okur. İstek
/// gövdesi ucun sunucu sınırını aşınca istemci isteği göndermez ve yanıt yereldir (T-M8-DZ-11 Tasarım 3):
/// <see cref="Status"/> 413, <see cref="Body"/> boş, <see cref="Problem"/> null; başlıklar yoktur.
/// </summary>
internal class ApiResponse
{
    /// <summary>HTTP durum kodu.</summary>
    internal required int Status { get; init; }

    /// <summary><c>ETag</c> başlığı (ör. <c>"abc"</c>); yoksa null.</summary>
    internal string? ETag { get; init; }

    /// <summary><c>Location</c> başlığı olduğu gibi; yoksa null.</summary>
    internal string? Location { get; init; }

    /// <summary><c>Retry-After</c> saniyesi; başlık yoksa ya da saniye değilse null.</summary>
    internal int? RetryAfter { get; init; }

    /// <summary>Gövde metni (UTF-8); gövdesiz yanıtta boş.</summary>
    internal required string Body { get; init; }

    /// <summary>4xx/5xx yanıtın problem gövdesi; gövde problem JSON'u değilse null.</summary>
    internal ProblemBody? Problem { get; init; }

    /// <summary>Durum 2xx.</summary>
    internal bool IsSuccess => Status is >= 200 and < 300;
}

/// <summary>Gövdesi bir DTO'ya okunan <c>/v1</c> yanıtı.</summary>
/// <typeparam name="T">Gövdenin tipi.</typeparam>
internal sealed class ApiResponse<T> : ApiResponse
{
    /// <summary>2xx yanıtın gövdesi; başka durumda ya da gövdesiz yanıtta null.</summary>
    internal T? Value { get; init; }
}
