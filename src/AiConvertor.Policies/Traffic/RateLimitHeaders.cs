using System.Globalization;

namespace AiConvertor.Policies.Traffic;

/// <summary>
/// Sınır aşımı yanıtının <c>Retry-After</c>, <c>RateLimit-Policy</c> ve <c>RateLimit</c> başlıkları (FR-4.8; IETF
/// httpapi-ratelimit-headers yapılandırılmış alanları; docs/politikalar.md "Sınır aşımı başlıkları").
/// </summary>
internal static class RateLimitHeaders
{
    /// <summary>Başlıkları bu sırayla döndürür. Politika id'si <c>[a-z0-9-]</c>'dir; tırnak içinde kaçış gerekmez.</summary>
    internal static KeyValuePair<string, string>[] Create(string policyId, long quota, long windowSeconds,
        long remaining, TimeSpan retryAfter)
    {
        var seconds = RetryAfterSeconds(retryAfter);
        var invariant = CultureInfo.InvariantCulture;

        // Değiştirilebilir depo negatif kalan döndürse de alan anlamını korur.
        return
        [
            new("Retry-After", seconds.ToString(invariant)),
            new("RateLimit-Policy", string.Create(invariant, $"\"{policyId}\";q={quota};w={windowSeconds}")),
            new("RateLimit", string.Create(invariant, $"\"{policyId}\";r={Math.Max(0, remaining)};t={seconds}")),
        ];
    }

    /// <summary>
    /// <c>max(1, ⌈retryAfter⌉)</c> saniye. Aşağı yuvarlama istemciyi süre dolmadan yeniden denemeye ve bir ret daha
    /// almaya iterdi; sıfır ise "hemen yeniden dene" anlamına gelirdi.
    /// </summary>
    internal static long RetryAfterSeconds(TimeSpan retryAfter)
    {
        var ticks = retryAfter.Ticks;
        var seconds = (ticks / TimeSpan.TicksPerSecond) + (ticks % TimeSpan.TicksPerSecond > 0 ? 1 : 0);
        return Math.Max(1, seconds);
    }
}
