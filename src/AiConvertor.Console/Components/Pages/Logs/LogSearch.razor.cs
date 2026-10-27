using System.Globalization;
using System.Text;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.Api.Contracts.Logs;
using AiConvertor.Console.Api;
using AiConvertor.Console.Components.Shared;
using AiConvertor.Console.Text;
using AiConvertor.Core.Configuration;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Components.Pages.Logs;

/// <summary>
/// Ortamın log araması (T-M8-11 Tasarım 1; FR-11.2 çekirdeği): süzgeç formu, sonuç tablosu ve sayfalama. Üstte
/// <see cref="TracingPanel"/> vardır.
/// <list type="bullet">
/// <item>Form GET'tir: 11 süzgeç ve <c>limit</c> (<see cref="FilterNames"/>). Sayfa sorgunun dolu değerlerini aynı
/// adlarla <c>GET …/logs</c>'a iletir; boş alan gönderilmez. Zaman verilmezse API'nin varsayılan penceresi (son bir
/// saat) geçerlidir. Doğrulama sunucudadır.</item>
/// <item>Tablo: zaman (UTC), metot, yol, durum, süre (ms), proxy, tüketici ve iz sayfasına bağlantı. Sonuç yoksa
/// <c>logs.empty</c> görünür.</item>
/// <item>Sayfa dolduysa (kayıt sayısı = <c>limit</c>, varsayılan 100) "daha eski" bağlantısı süzgeçleri ve
/// <c>before=&lt;son kaydın id'si&gt;</c>'yi taşır. <c>before</c> varsa "en yeni" bağlantısı süzgeçleri taşır.</item>
/// <item>422 ERR-602: <c>query.&lt;ad&gt;</c> hatası formdaki alanın yanında görünür; hata görünümü bütün satırları
/// gösterir. 503 ERR-611: <c>logs.busy</c> ve varsa <c>Retry-After</c> saniyesi. 503 ERR-612: <c>logs.timeout</c>
/// (zaman aralığını ya da sorguyu daraltın). Ortam yoksa sayfa 404'tür; öteki yanıt hata görünümüdür.</item>
/// </list>
/// </summary>
public partial class LogSearch
{
    /// <summary>
    /// <c>limit</c> verilmezse API'nin sayfa boyu (<c>TrafficLogQuery.DefaultLimit</c>; Console Analytics'e başvurmaz).
    /// </summary>
    internal const int DefaultLimit = 100;

    private const string BeforeParameter = "before";
    private const string LimitParameter = "limit";
    private const string QueryPathPrefix = "query.";

    /// <summary>Form alanları ve <c>/v1</c> sorgusunun parametreleri, sırasıyla: 11 süzgeç ve <c>limit</c>.</summary>
    internal static readonly IReadOnlyList<string> FilterNames =
    [
        "from", "to", "status", "proxy_id", "method", "consumer_id", "correlation_id", "trace_id", "client_ip",
        "error_code", "q", LimitParameter,
    ];

    /// <summary>Ortamın adı (yol parametresi).</summary>
    [Parameter]
    public string EnvironmentName { get; set; } = "";

    [Inject]
    private NavigationManager Navigation { get; set; } = default!;

    private bool Valid { get; set; }

    /// <summary>Sorgunun dolu süzgeç değerleri (ad → ilk değer).</summary>
    private Dictionary<string, string> Values { get; } = new(StringComparer.Ordinal);

    private string? Before { get; set; }

    private int Limit { get; set; } = DefaultLimit;

    private IReadOnlyList<TrafficLogItem>? Items { get; set; }

    private IReadOnlyList<string> ProxyIds { get; set; } = [];

    private ApiResponse? Failure { get; set; }

    private ApiResponse? ProxyFailure { get; set; }

    private Dictionary<string, string> FieldErrors { get; } = new(StringComparer.Ordinal);

    private bool Busy { get; set; }

    private string? RetryAfter { get; set; }

    private bool TimedOut { get; set; }

    private string? NewestLink { get; set; }

    private string? OlderLink { get; set; }

    private string SelfPath => ApiPath.Format("/console/environments/{0}/logs", EnvironmentName);

    private IEnumerable<FilterField> Fields => FilterNames.Select(name =>
        new FilterField(name, "logs-" + name.Replace('_', '-'), FieldLabel(name), FieldType(name)));

    /// <summary>
    /// Sorgu dizesi: <c>?ad=değer&amp;…</c>, değerler <see cref="Uri.EscapeDataString(string)"/>'den geçer; çift yoksa
    /// boş.
    /// </summary>
    internal static string QueryString(IEnumerable<KeyValuePair<string, string>> pairs)
    {
        var builder = new StringBuilder();
        foreach (var (name, value) in pairs)
        {
            builder.Append(builder.Length == 0 ? '?' : '&').Append(name).Append('=')
                .Append(Uri.EscapeDataString(value));
        }

        return builder.ToString();
    }

    protected override async Task OnInitializedAsync()
    {
        Valid = JsonEditor.IsPathSegment(EnvironmentName);
        if (!Valid)
        {
            Navigation.NotFound();
            return;
        }

        ReadQuery();
        if (await SearchAsync())
        {
            await LoadProxiesAsync();
        }
    }

    // Parametre tekrarlanırsa ilk değer kullanılır; boş değer süzgece girmez.
    private void ReadQuery()
    {
        var query = HttpContext?.Request.Query;
        foreach (var name in FilterNames.Append(BeforeParameter))
        {
            if (query is not null && query.TryGetValue(name, out var values) && values.Count > 0
                && values[0] is { Length: > 0 } value)
            {
                Values[name] = value;
            }
        }

        if (Values.Remove(BeforeParameter, out var before))
        {
            Before = before;
        }

        if (Values.TryGetValue(LimitParameter, out var limit)
            && int.TryParse(limit, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed) && parsed > 0)
        {
            Limit = parsed;
        }
    }

    // Ortam yoksa false: sayfa 404'tür ve proxy listesi okunmaz.
    private async Task<bool> SearchAsync()
    {
        var path = ApiPath.Format("/v1/environments/{0}/logs", EnvironmentName)
            + QueryString(Before is null ? Filters() : Filters().Append(new(BeforeParameter, Before)));
        var response = await Api.GetAsync(path, ManagementJsonContext.Client.TrafficLogList, Aborted);
        NewestLink = Before is null ? null : SelfPath + QueryString(Filters());
        if (response.Value is { } list)
        {
            Items = list.Items;
            if (Items.Count > 0 && Items.Count >= Limit)
            {
                OlderLink = SelfPath + QueryString(Filters().Append(new(BeforeParameter,
                    ConsoleFormat.Number(Items[^1].Id))));
            }
        }
        else if (response.Status == StatusCodes.Status404NotFound)
        {
            Navigation.NotFound();
            return false;
        }
        else if (IsCode(response, ManagementErrors.LogStoreUnavailable.Code))
        {
            Busy = true;
            RetryAfter = response.RetryAfter is { } seconds ? ConsoleFormat.Number(seconds) : null;
        }
        else if (IsCode(response, ManagementErrors.SearchTimeout.Code))
        {
            TimedOut = true;
        }
        else
        {
            Failure = response;
            ReadFieldErrors(response);
        }

        return true;
    }

    private async Task LoadProxiesAsync()
    {
        var response = await Api.GetAsync("/v1/proxies", ManagementJsonContext.Client.ResourceListProxySummary,
            Aborted);
        if (response.Value is { } list)
        {
            ProxyIds = [.. list.Items.Select(proxy => proxy.Id)];
        }
        else
        {
            ProxyFailure = response;
        }
    }

    // 422'nin query.<ad> satırları formdaki alanın yanında gösterilir; aynı alanın birden çok satırı birleştirilir.
    private void ReadFieldErrors(ApiResponse response)
    {
        if (response.Status != StatusCodes.Status422UnprocessableEntity || response.Problem?.Errors is not { } errors)
        {
            return;
        }

        foreach (var error in errors)
        {
            if (!error.Path.StartsWith(QueryPathPrefix, StringComparison.Ordinal))
            {
                continue;
            }

            var name = error.Path[QueryPathPrefix.Length..];
            if (FilterNames.Contains(name, StringComparer.Ordinal))
            {
                var text = ErrorText(error.Code, error.Message);
                FieldErrors[name] = FieldErrors.TryGetValue(name, out var previous) ? previous + " " + text : text;
            }
        }
    }

    private IEnumerable<KeyValuePair<string, string>> Filters() =>
        FilterNames.Where(Values.ContainsKey).Select(name => KeyValuePair.Create(name, Values[name]));

    private string? Value(string name) => Values.GetValueOrDefault(name);

    private string? ErrorId(FilterField field) => FieldErrors.ContainsKey(field.Name) ? field.Id + "-error" : null;

    private string ErrorText(string code, string message) => code switch
    {
        ConfigErrorCodes.InvalidValue => T["logs.query.invalid_value"],
        ConfigErrorCodes.OutOfRange => T["logs.query.out_of_range"],
        _ => message,
    };

    private string FieldLabel(string name) => name switch
    {
        "from" => T["logs.from"],
        "to" => T["logs.to"],
        "status" => T["logs.status"],
        "proxy_id" => T["logs.proxy_id"],
        "method" => T["logs.method"],
        "consumer_id" => T["logs.consumer_id"],
        "correlation_id" => T["logs.correlation_id"],
        "trace_id" => T["logs.trace_id"],
        "client_ip" => T["logs.client_ip"],
        "error_code" => T["logs.error_code"],
        "q" => T["logs.q"],
        _ => T["logs.limit"],
    };

    private string? TraceLink(string traceId) => JsonEditor.IsPathSegment(traceId)
        ? ApiPath.Format("/console/environments/{0}/traces/{1}", EnvironmentName, traceId)
        : null;

    private static string FieldType(string name) => name switch
    {
        "status" or LimitParameter => "number",
        "q" => "search",
        _ => "text",
    };

    private static bool IsCode(ApiResponse response, string code) =>
        string.Equals(response.Problem?.Code, code, StringComparison.Ordinal);

    /// <summary>Formun bir alanı: sorgu adı, öğe kimliği, etiket ve <c>input</c> tipi.</summary>
    private sealed record FilterField(string Name, string Id, string Label, string Type);
}
