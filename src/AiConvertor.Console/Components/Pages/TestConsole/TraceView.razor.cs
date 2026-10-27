using System.Buffers;
using System.Globalization;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Logs;
using AiConvertor.Console.Api;
using AiConvertor.Console.Components.Shared;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Components.Pages.TestConsole;

/// <summary>
/// Bir isteğin iz sayfası (T-M8-11 Tasarım 4; FR-11.5 çekirdeği). <c>traceId</c> 32 küçük harf hex değilse sayfa
/// 404'tür ve <c>/v1</c> çağrılmaz. Kayıt <c>GET …/logs?trace_id=&lt;id&gt;&amp;from=&lt;şimdi − 1 sa&gt;</c> ile
/// okunur; aynı izli birden çok kayıtta izi olan ilk (en yeni) kayıt, yoksa ilk kayıt gösterilir. Üç durum vardır:
/// <list type="number">
/// <item>Kayıt ve <c>trace</c> var: kaydın özeti ve <see cref="TraceTimeline"/>.</item>
/// <item>Kayıt var, <c>trace</c> yok: <c>trace.not_applied</c> (izleme bu isteğe uygulanmadı; isteği yeniden gönderin).
/// Yenileme yoktur: kayıt izsiz yazılmıştır ve değişmez.</item>
/// <item>Kayıt yok: <c>trace.pending</c> ve <see cref="RefreshMeta"/> (<see cref="RefreshSeconds"/> sn,
/// en çok <see cref="RefreshLimit"/> deneme). Worker kaydı toplu gönderir; kayıt birkaç saniye sonra görünür.</item>
/// </list>
/// Ortam yoksa sayfa 404'tür; öteki yanıt (ör. 503 ERR-611) hata görünümüdür.
/// </summary>
public partial class TraceView
{
    /// <summary>Bekleyen kaydın yenileme aralığı (sn).</summary>
    internal const int RefreshSeconds = 2;

    /// <summary>Bekleyen kaydın en çok yenileme sayısı (2 sn aralıkla ≈ 1 dk).</summary>
    internal const int RefreshLimit = 30;

    /// <summary>Aramanın penceresi: iz oturumu 5 dk'dır; kayıt son bir saatte aranır.</summary>
    internal static readonly TimeSpan SearchWindow = TimeSpan.FromHours(1);

    private const int TraceIdLength = 32;

    private static readonly SearchValues<char> LowerHex = SearchValues.Create("0123456789abcdef");

    /// <summary>Ortamın adı (yol parametresi).</summary>
    [Parameter]
    public string EnvironmentName { get; set; } = "";

    /// <summary>W3C trace id (yol parametresi): 32 küçük harf hex.</summary>
    [Parameter]
    public string TraceId { get; set; } = "";

    [Inject]
    private NavigationManager Navigation { get; set; } = default!;

    [Inject]
    private TimeProvider Time { get; set; } = default!;

    private bool Valid { get; set; }

    private bool Searched { get; set; }

    private TrafficLogItem? Record { get; set; }

    private ApiResponse? Failure { get; set; }

    private string SelfPath => ApiPath.Format("/console/environments/{0}/traces/{1}", EnvironmentName, TraceId);

    /// <summary>W3C trace id biçimi: tam 32 karakter, yalnız <c>0-9a-f</c>.</summary>
    internal static bool IsTraceId(string? value) =>
        value is { Length: TraceIdLength } && !value.AsSpan().ContainsAnyExcept(LowerHex);

    /// <summary>RFC 3339 UTC zamanı, saniye hassasiyetinde (ör. <c>2026-10-16T07:00:00Z</c>).</summary>
    internal static string Rfc3339(DateTimeOffset value) =>
        value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    protected override async Task OnInitializedAsync()
    {
        Valid = JsonEditor.IsPathSegment(EnvironmentName) && IsTraceId(TraceId);
        if (!Valid)
        {
            Navigation.NotFound();
            return;
        }

        var path = ApiPath.Format("/v1/environments/{0}/logs", EnvironmentName) + "?trace_id=" + TraceId + "&from="
            + Uri.EscapeDataString(Rfc3339(Time.GetUtcNow() - SearchWindow));
        var response = await Api.GetAsync(path, ManagementJsonContext.Client.TrafficLogList, Aborted);
        if (response.Value is { } list)
        {
            Record = list.Items.FirstOrDefault(item => item.Trace is not null) ?? list.Items.FirstOrDefault();
            Searched = true;
        }
        else if (response.Status == StatusCodes.Status404NotFound)
        {
            Navigation.NotFound();
        }
        else
        {
            Failure = response;
        }
    }
}
