using AiConvertor.Core.Configuration;
using AiConvertor.Gateway.Forwarding;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;

namespace AiConvertor.Gateway.Upstreams;

/// <summary>
/// Upstream'in varsayılanları <see cref="UpstreamDefaults"/>'tan çözülmüş retry ayarları, gecikme takvimi, yeniden
/// deneme uygunluğu ve yeni deneme kararı (FR-2.6). Derlemede upstream başına bir kez kurulur ve değişmezdir. Kurallar:
/// docs/snapshot-bicimi.md → "Yeniden deneme ve failover".
/// </summary>
internal sealed class RetryPolicy
{
    public const string IdempotencyKeyHeaderName = "Idempotency-Key";

    private RetryPolicy(int count, BackoffType backoff, TimeSpan delay, int multiplier, TimeSpan maxDelay,
        bool onTimeout, StatusCodeSet statuses, int budgetPercent)
    {
        Count = count;
        Backoff = backoff;
        Delay = delay;
        Multiplier = multiplier;
        MaxDelay = maxDelay;
        OnTimeout = onTimeout;
        Statuses = statuses;
        BudgetPercent = budgetPercent;
    }

    /// <summary>
    /// <c>retry</c> yazılmamış upstream: primary yeniden denenmez, gecikme yoktur; failover yalnız bağlantı hatasında
    /// tetiklenir. Failover denemeleri de retry bütçesinden birim alır (T-M3-09); oran varsayılandır.
    /// </summary>
    public static RetryPolicy None { get; } = new(0, BackoffType.Fixed, TimeSpan.Zero,
        UpstreamDefaults.RetryMultiplier, TimeSpan.Zero, false, default, UpstreamDefaults.RetryBudgetPercent);

    /// <summary>
    /// Primary'de en çok yeniden deneme sayısı; 0 ise <c>on_timeout</c> ve <c>statuses</c> yalnız failover'ı tetikler.
    /// </summary>
    public int Count { get; }

    public BackoffType Backoff { get; }

    public TimeSpan Delay { get; }

    public int Multiplier { get; }

    public TimeSpan MaxDelay { get; }

    public bool OnTimeout { get; }

    /// <summary>Yanıtı atılıp yeniden denenen durum kodları (<c>retry.statuses</c>); doğrulayıcı 400–599 ile sınırlar.</summary>
    public StatusCodeSet Statuses { get; }

    public int BudgetPercent { get; }

    public static RetryPolicy Resolve(RetrySettings? retry) => retry is null
        ? None
        : new RetryPolicy(retry.Count, retry.Backoff,
            TimeSpan.FromMilliseconds(retry.DelayMs ?? UpstreamDefaults.RetryDelayMs),
            retry.Multiplier ?? UpstreamDefaults.RetryMultiplier,
            TimeSpan.FromMilliseconds(retry.MaxDelayMs ?? UpstreamDefaults.RetryMaxDelayMs),
            retry.OnTimeout, StatusCodeSet.Create(retry.Statuses),
            retry.BudgetPercent ?? UpstreamDefaults.RetryBudgetPercent);

    /// <summary>
    /// <paramref name="reattempt"/>. yeniden denemeden (1'den başlar; retry ve failover birlikte sayılır) önceki gecikme:
    /// <c>fixed</c>'te <see cref="Delay"/>, <c>exponential</c>'da <c>min(Delay × Multiplier^(n−1), MaxDelay)</c>.
    /// </summary>
    public TimeSpan DelayBefore(int reattempt)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(reattempt, 1);
        if (Backoff != BackoffType.Exponential)
        {
            return Delay;
        }

        // Çarpım üst sınıra ulaşınca durur; doğrulanmış aralıklarda (≤ 10 sn × 10) taşma olmaz.
        var ticks = Delay.Ticks;
        for (var n = 1; n < reattempt && ticks < MaxDelay.Ticks; n++)
        {
            ticks *= Multiplier;
        }

        return TimeSpan.FromTicks(Math.Min(ticks, MaxDelay.Ticks));
    }

    /// <summary>
    /// Başarısız denemenin sınıfına göre yeni deneme uygun mu; tekrar oynatılabilirlik ayrıca aranır. Atılmış durum kodlu
    /// yanıt uygundur (transformer yalnız koşullar sağlanınca atar). Yönlendirme izleyen profilde bağlantı hatası, istek
    /// önceki bir hop'ta iletilmiş olabileceği için iletim hatası gibi işlenir.
    /// </summary>
    public bool AllowsReattempt(UpstreamAttemptKind kind, bool discarded, bool safeRequest, bool followsRedirects) =>
        discarded || kind switch
        {
            UpstreamAttemptKind.ConnectFailure when !followsRedirects => true,
            UpstreamAttemptKind.ConnectFailure or UpstreamAttemptKind.Timeout or UpstreamAttemptKind.TransportFailure =>
                OnTimeout && safeRequest,
            _ => false,
        };

    /// <summary>
    /// Yeni deneme yapılabilir mi: deneme kararının tek yeri (FR-2.6, 3M-4). İletim döngüsü deneme bitince, transformer
    /// durum kodlu yanıtı atmadan önce çağırır. Koşullar bu sırayla denetlenir ve ilk sağlanmayan koşul false verir:
    /// <list type="number">
    /// <item>Uygunluk (durum ve idempotentlik): <paramref name="status"/> sıfırdan büyükse (atılacak yanıt) durum
    /// <see cref="Statuses"/>'tadır ve istek güvenlidir; sıfırsa <see cref="AllowsReattempt"/> (yönlendirme izleyen
    /// profil upstream'in bağlantı profilinden okunur).</item>
    /// <item>Gövde yeniden gönderilebilir (<see cref="UpstreamForwarder.IsReplayable"/>).</item>
    /// <item>İzin verecek bir hedef var (<see cref="UpstreamRuntime.HasAvailableCandidate"/>). Kalan primary hakkı,
    /// failover konumu ve kaçınılan hedef <paramref name="context"/>'ten okunur.</item>
    /// <item>Sonraki gecikme deadline'a sığar (<see cref="UpstreamForwarder.FitsDeadline"/>); gecikme
    /// <see cref="GatewayRequestContext.AttemptNumber"/>'dan hesaplanır.</item>
    /// <item>Retry bütçesinden bir birim alınır. <paramref name="discarded"/> ise birim atma kararında alınmıştır ve
    /// yeniden alınmaz. Bütçe tükendiyse <see cref="GatewayRequestContext.RetryBudgetExhausted"/> yazılır.</item>
    /// </list>
    /// Bütçe birimi yalnız diğer bütün koşullar sağlanınca alınır; diğer koşullar durumu değiştirmez. İstek yolundadır ve
    /// ayırma yapmaz.
    /// </summary>
    /// <param name="upstream">Bu politikanın upstream'i: hedefler, bütçe ve bağlantı profili.</param>
    /// <param name="httpContext">İstek; gövdenin yeniden gönderilebilirliği buradan okunur.</param>
    /// <param name="context">Denemenin konumu (numara, kalan hak, failover konumu, son primary) ve deadline'ı.</param>
    /// <param name="kind">Biten denemenin sınıfı; <paramref name="status"/> sıfırdan büyükse kullanılmaz.</param>
    /// <param name="status">Transformer'ın atmayı değerlendirdiği yanıtın durumu; deneme bittikten sonra 0.</param>
    /// <param name="discarded">Biten denemenin yanıtı yeniden deneme için atıldı mı.</param>
    /// <param name="safeRequest">İstek iletildikten sonra yeniden gönderilebilir mi (<see cref="IsSafeRequest"/>).</param>
    /// <param name="now">Karar anı.</param>
    public bool CanAttemptAgain(UpstreamRuntime upstream, HttpContext httpContext, GatewayRequestContext context,
        UpstreamAttemptKind kind, int status, bool discarded, bool safeRequest, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(upstream);
        ArgumentNullException.ThrowIfNull(context);
        var eligible = status > 0
            ? safeRequest && Statuses.Contains(status)
            : AllowsReattempt(kind, discarded, safeRequest, upstream.ClientKey.Options.MaxAutomaticRedirections > 0);
        if (!eligible
            || !UpstreamForwarder.IsReplayable(httpContext, context)
            || !upstream.HasAvailableCandidate(now, context.RemainingPrimaryAttempts, context.FailoverCursor,
                context.LastPrimaryIndex)
            || !UpstreamForwarder.FitsDeadline(context.Deadline, now, DelayBefore(context.AttemptNumber)))
        {
            return false;
        }

        if (discarded || upstream.ProxyState.TryAcquireRetry(BudgetPercent, now))
        {
            return true;
        }

        context.RetryBudgetExhausted = true;
        return false;
    }

    /// <summary>
    /// İletildikten sonra yeniden gönderilebilen istek: metot <c>GET</c>, <c>HEAD</c>, <c>OPTIONS</c>, <c>PUT</c> ya da
    /// <c>DELETE</c>'tir (büyük/küçük harf duyarlı) ya da boş olmayan bir <c>Idempotency-Key</c> değeri vardır.
    /// </summary>
    public static bool IsSafeRequest(string method, StringValues idempotencyKeys)
    {
        if (method is "GET" or "HEAD" or "OPTIONS" or "PUT" or "DELETE")
        {
            return true;
        }

        foreach (var key in idempotencyKeys)
        {
            if (!string.IsNullOrEmpty(key))
            {
                return true;
            }
        }

        return false;
    }
}
