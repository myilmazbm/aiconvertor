namespace AiConvertor.Api.Contracts.Common;

/// <summary>
/// <c>/v1</c> isteklerinin gövde ve alan sınırları (8M4-4; docs/yonetim-api.md "Genel kurallar", "Giriş ve kısıtlama",
/// "İçe aktarma isteği", "İstek alanları"). Tek kaynak budur: kontrol düzleminin uçları ve konsol bu sabitleri kullanır,
/// kopya tutmaz. Gövde sınırları UTF-8 bayt, alan sınırları karakter (UTF-16 kod birimi) ya da öğe sayar; tam sınır
/// kabul edilir.
/// </summary>
public static class ManagementRequestLimits
{
    /// <summary>Uçların varsayılan gövde sınırı (1 MiB).</summary>
    public const int DefaultBodyBytes = 1_048_576;

    /// <summary><c>POST /v1/auth/login</c> gövde sınırı (8 KiB): anonim gövde doğrulama kapısından önce tamponlanır.</summary>
    public const int LoginBodyBytes = 8_192;

    /// <summary><c>POST /v1/proxies/import</c> gövde sınırı (8 MiB); en büyük uç sınırıdır.</summary>
    public const int ImportBodyBytes = 8_388_608;

    /// <summary>İçe aktarmada <c>source.content</c>'in UTF-8 bayt sınırı (5 MiB).</summary>
    public const int ImportContentBytes = 5_242_880;

    /// <summary>İçe aktarmada <c>targets</c>'ın en çok öğe sayısı.</summary>
    public const int ImportTargets = 64;

    /// <summary>Test isteğinde <c>method</c>'un en çok karakter sayısı.</summary>
    public const int TestRequestMethodChars = 32;

    /// <summary>Test isteğinde <c>path</c>'in en çok karakter sayısı.</summary>
    public const int TestRequestPathChars = 2_048;

    /// <summary>Test isteğinde <c>headers</c>'ın en çok öğe sayısı.</summary>
    public const int TestRequestHeaders = 32;

    /// <summary>Test isteğinde başlık adının en çok karakter sayısı.</summary>
    public const int TestRequestHeaderNameChars = 128;

    /// <summary>Test isteğinde başlık değerinin en çok karakter sayısı.</summary>
    public const int TestRequestHeaderValueChars = 4_096;

    /// <summary>Test isteğinde <c>body</c>'nin en çok UTF-8 bayt sayısı.</summary>
    public const int TestRequestBodyBytes = 524_288;
}
