using System.Buffers;
using System.Globalization;
using System.Text.Json;
using AiConvertor.Analytics.Logs;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.Api.Contracts.Logs;
using AiConvertor.Api.Contracts.Problems;
using AiConvertor.ControlPlane.Configuration;
using AiConvertor.ControlPlane.Deployment;
using AiConvertor.ControlPlane.Http;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Sync;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace AiConvertor.ControlPlane.Logs;

/// <summary>
/// Log arama ucu (docs/yonetim-api.md "Log araması"; FR-11.2 çekirdeği, K-036 (d)): <c>viewer</c>; MVP'de kapsam sınırı
/// yoktur. Ortamın varlığı yapılandırma deposundan okunur (öteki uçlarla tutarlı); arama log deposundadır ve yapılandırma
/// deposuna yazmaz. Log deposu erişilemez, dolu ya da meşgulse 503 ERR-611 döner (meşgulde <c>Retry-After</c> ile); arama
/// süre bütçesini aşarsa 503 ERR-612 döner (<c>Retry-After</c> yok, 7M2-3). Öteki yönetim işlemleri sürer (MR-8).
/// </summary>
internal sealed class LogSearchEndpoints(IConfigStore store, ITrafficLogStore logs, TimeProvider time)
{
    /// <summary><c>from</c> verilmezse <c>to</c>'dan bu kadar öncesidir.</summary>
    internal static readonly TimeSpan DefaultWindow = TimeSpan.FromHours(1);

    /// <summary>
    /// Arama tavanı doluyken (<see cref="LogStoreFailure.Busy"/>) yazılan <c>Retry-After</c>: yuvalar kısa sürede boşalır;
    /// istemci kısa süre sonra yeniden dener (giriş kapısıyla aynı değer).
    /// </summary>
    internal static readonly TimeSpan BusyRetryAfter = TimeSpan.FromSeconds(1);

    internal const string TraceIdMessage = "trace_id must be 32 lowercase hexadecimal characters.";

    private const string RouteKey = "environment";
    private const int TraceIdLength = 32;

    private static readonly SearchValues<char> LowerHex = SearchValues.Create("0123456789abcdef");

    public static void Map(RouteGroupBuilder v1)
    {
        ArgumentNullException.ThrowIfNull(v1);
        v1.MapGet("/environments/{environment}/logs", context => Resolve(context).SearchAsync(context));
    }

    /// <summary>
    /// Sıra: ortam (404 ERR-603), sorgu parametreleri (422 ERR-602, yol <c>query.&lt;ad&gt;</c>), log deposu (503 ERR-611;
    /// bütçe aşımında 503 ERR-612); 200 <see cref="TrafficLogList"/>.
    /// </summary>
    internal async Task SearchAsync(HttpContext context)
    {
        var environment = context.Request.RouteValues[RouteKey] is string { Length: > 0 } name
            ? name
            : throw new ManagementProblemException(ManagementErrors.NotFound);
        var ct = context.RequestAborted;
        await using (var read = await store.BeginAsync(StoreAccess.Read, ct))
        {
            await DeploymentService.EnsureEnvironmentAsync(read, environment, ct);
        }

        var query = ParseQuery(context.Request.Query, environment, time.GetUtcNow(), out var errors);
        if (query is null)
        {
            throw new ManagementProblemException(ManagementErrors.ValidationFailed, errors);
        }

        IReadOnlyList<StoredTrafficLog> found;
        try
        {
            found = await logs.SearchAsync(query, ct);
        }
        catch (LogStoreUnavailableException ex)
        {
            throw ex.Reason switch
            {
                LogStoreFailure.Timeout => new ManagementProblemException(ManagementErrors.SearchTimeout),
                LogStoreFailure.Busy => new ManagementProblemException(ManagementErrors.LogStoreUnavailable,
                    retryAfter: BusyRetryAfter),
                _ => new ManagementProblemException(ManagementErrors.LogStoreUnavailable),
            };
        }

        var items = new List<TrafficLogItem>(found.Count);
        foreach (var log in found)
        {
            items.Add(Item(log));
        }

        await ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, null, JsonSerializer.SerializeToUtf8Bytes(
            new TrafficLogList { Items = items }, ManagementJsonContext.Default.TrafficLogList));
    }

    /// <summary>
    /// Sorgu parametrelerini okur; hata varsa null döner ve <paramref name="errors"/> hepsini parametre sırasıyla taşır.
    /// <c>to</c> verilmezse <paramref name="now"/>, <c>from</c> verilmezse <c>to</c> − 1 sa'tir. <c>from</c> ≥ <c>to</c>
    /// denetimi varsayılanlardan sonra yapılır (T-M7-09 (1)): <c>invalid_value</c>, yol <c>from</c> verildiyse
    /// <c>query.from</c>, değilse <c>query.to</c>. Zamanlardan biri okunamadıysa denetim yapılmaz.
    /// </summary>
    internal static TrafficLogQuery? ParseQuery(IQueryCollection query, string environment, DateTimeOffset now,
        out List<ProblemError> errors)
    {
        // Üyeler sırayla okunur; hatalar parametre tablosunun sırasıyla toplanır.
        var parameters = new SearchParameters(query);
        var from = parameters.Time(SearchParameters.FromKey);
        var to = parameters.Time(SearchParameters.ToKey);
        var timesRead = parameters.Errors.Count == 0;

        // Denetim ve çıkarma aynı saatte (UTC) yapılır. DateTimeOffset çıkarması yerel saatte çalışır; negatif sapmalı bir
        // to'nun yerel saati takvimin başına UTC'sinden yakındır ve çıkarma taşardı.
        var end = (to ?? now).ToUniversalTime();

        // 0001-01-01'e bir saatten yakın bir to ile pencere takvimin başından başlar.
        var start = from ?? (end.UtcTicks >= DefaultWindow.Ticks ? end - DefaultWindow : DateTimeOffset.MinValue);
        if (timesRead && start >= end)
        {
            // Yalnız from verilip şimdiden sonraysa da aralık boştur; boş liste yerine istemcinin hatası bildirilir.
            parameters.Add(from is null ? SearchParameters.ToKey : SearchParameters.FromKey, ConfigErrorCodes.InvalidValue,
                SearchParameters.TimeRangeMessage);
        }

        var result = new TrafficLogQuery
        {
            Environment = environment,
            From = start,
            To = end,
            ProxyId = parameters.Text("proxy_id"),
            Status = (int?)parameters.Integer("status", 100, 599),
            Method = parameters.Text("method"),
            ConsumerId = parameters.Text("consumer_id"),
            CorrelationId = parameters.Text("correlation_id"),
            TraceId = parameters.Text("trace_id", IsTraceId, TraceIdMessage),
            ClientIp = parameters.Text("client_ip"),
            ErrorCode = parameters.Text("error_code"),
            Text = parameters.Text("q", TrafficLogQuery.MaxTextLength),
            BeforeId = parameters.Integer("before", 1, long.MaxValue),
            Limit = (int?)parameters.Integer("limit", 1, TrafficLogQuery.MaxLimit) ?? TrafficLogQuery.DefaultLimit,
        };
        errors = parameters.Errors;
        return errors.Count > 0 ? null : result;
    }

    private static bool IsTraceId(string value) =>
        value.Length == TraceIdLength && !value.AsSpan().ContainsAnyExcept(LowerHex);

    /// <summary>Depodaki kaydın yanıt öğesi: alanlar olduğu gibi; <c>at</c> Unix milisaniyesinden UTC zamana çevrilir.</summary>
    internal static TrafficLogItem Item(StoredTrafficLog log)
    {
        var record = log.Message;
        return new TrafficLogItem
        {
            Id = log.Id,
            Environment = log.Environment,
            WorkerId = log.WorkerId,
            At = DateTimeOffset.FromUnixTimeMilliseconds(record.At),
            Revision = record.Revision,
            ProxyId = record.ProxyId,
            Method = record.Method,
            Path = record.Path,
            Status = record.Status,
            DurationMs = record.DurationMs,
            ClientIp = record.ClientIp,
            CorrelationId = record.CorrelationId,
            TraceId = record.TraceId,
            ErrorCode = record.ErrorCode,
            ConsumerId = record.ConsumerId,
            CredentialId = record.CredentialId,
            AuthMethod = record.AuthMethod,
            ProxyKeyClientId = record.ProxyKeyClientId,
            Trace = record.Trace is { } trace ? Trace(trace) : null,
        };
    }

    private static TrafficLogTrace Trace(TraceMessage trace)
    {
        var spans = new List<TrafficLogSpan>(trace.Spans.Count);
        foreach (var span in trace.Spans)
        {
            spans.Add(new TrafficLogSpan
            {
                Kind = span.Kind,
                PolicyId = span.PolicyId,
                PolicyType = span.PolicyType,
                StartMicroseconds = span.StartMicroseconds,
                DurationMicroseconds = span.DurationMicroseconds,
                Outcome = span.Outcome,
                SkipReason = span.SkipReason,
                Attempts = span.Attempts,
            });
        }

        return new TrafficLogTrace { Spans = spans, Truncated = trace.Truncated };
    }

    private static LogSearchEndpoints Resolve(HttpContext context) =>
        context.RequestServices.GetRequiredService<LogSearchEndpoints>();
}

/// <summary>
/// Arama uçlarının (log ve audit) sorgu parametresi okuyucusu (docs/yonetim-api.md "Hata yolu biçimleri"). Hatalar
/// <c>query.&lt;ad&gt;</c> yoluyla toplanır: tekrarlanan parametre, sayı ya da zaman olmayan değer <c>invalid_value</c>,
/// aralık ya da uzunluk dışı değer <c>out_of_range</c>'tir. Mesajlar sabittir; istekten gelen değeri içermez.
/// </summary>
internal sealed class SearchParameters(IQueryCollection query)
{
    internal const string FromKey = "from";
    internal const string ToKey = "to";
    internal const string TimeRangeMessage = "from must be earlier than to.";

    // RFC 3339 date-time: büyük T ve Z; kesir 1–7 basamak (".F…" kesirsiz biçimi de kabul eder); sapma ±hh:mm.
    private static readonly string[] TimeFormats =
    [
        "yyyy'-'MM'-'dd'T'HH':'mm':'ss.FFFFFFF'Z'",
        "yyyy'-'MM'-'dd'T'HH':'mm':'ss.FFFFFFFzzz",
    ];

    /// <summary>Toplanan hatalar, okuma sırasıyla.</summary>
    public List<ProblemError> Errors { get; } = [];

    /// <summary>Parametrenin tek değeri; yoksa null. Tekrarlanan parametre hata ekler ve null döner.</summary>
    public string? Text(string name)
    {
        if (!query.TryGetValue(name, out var values))
        {
            return null;
        }

        if (values.Count != 1 || values[0] is not { } value)
        {
            Add(name, ConfigErrorCodes.InvalidValue, name + " must not be repeated.");
            return null;
        }

        return value;
    }

    /// <summary>Kurala (<paramref name="rule"/>) uyan metin; uymazsa <c>invalid_value</c> ve <paramref name="message"/>.</summary>
    public string? Text(string name, Func<string, bool> rule, string message)
    {
        var value = Text(name);
        if (value is not null && !rule(value))
        {
            Add(name, ConfigErrorCodes.InvalidValue, message);
            return null;
        }

        return value;
    }

    /// <summary>Uzunluğu 1–<paramref name="maxLength"/> karakter olan metin; aksi halde <c>out_of_range</c>.</summary>
    public string? Text(string name, int maxLength)
    {
        var value = Text(name);
        if (value is { Length: 0 } || value?.Length > maxLength)
        {
            Add(name, ConfigErrorCodes.OutOfRange,
                string.Create(CultureInfo.InvariantCulture, $"{name} must be 1-{maxLength} characters."));
            return null;
        }

        return value;
    }

    /// <summary>
    /// İsteğe bağlı eksi işaretli ondalık tam sayı, [<paramref name="min"/>, <paramref name="max"/>]. Sayı değilse
    /// <c>invalid_value</c>; long aralığını aşan sayı da sayıdır ve <c>out_of_range</c> alır.
    /// </summary>
    public long? Integer(string name, long min, long max)
    {
        if (Text(name) is not { } text)
        {
            return null;
        }

        var negative = text.StartsWith('-');
        var digits = text.AsSpan(negative ? 1 : 0);
        if (digits.IsEmpty || digits.ContainsAnyExceptInRange('0', '9'))
        {
            Add(name, ConfigErrorCodes.InvalidValue, name + " must be an integer.");
            return null;
        }

        var value = long.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var parsed)
            ? parsed
            : negative ? long.MinValue : long.MaxValue;
        if (value < min || value > max)
        {
            Add(name, ConfigErrorCodes.OutOfRange, max == long.MaxValue
                ? string.Create(CultureInfo.InvariantCulture, $"{name} must be at least {min}.")
                : string.Create(CultureInfo.InvariantCulture, $"{name} must be between {min} and {max}."));
            return null;
        }

        return value;
    }

    /// <summary>RFC 3339 zaman (<see cref="TryParseTime"/>); aksi halde <c>invalid_value</c>.</summary>
    public DateTimeOffset? Time(string name)
    {
        if (Text(name) is not { } text)
        {
            return null;
        }

        if (!TryParseTime(text, out var value))
        {
            Add(name, ConfigErrorCodes.InvalidValue, name + " must be an RFC 3339 date-time with a time zone offset.");
            return null;
        }

        return value;
    }

    /// <summary>
    /// <c>from</c> (dahil) ve <c>to</c> (hariç); varsayılansız aramanın (audit) aralığı. İkisi de geçerliyse ve
    /// <c>from</c> ≥ <c>to</c> ise <c>query.from</c>'a <c>invalid_value</c> eklenir. Log araması denetimi varsayılanlardan
    /// sonra kendisi yapar (<see cref="LogSearchEndpoints.ParseQuery"/>).
    /// </summary>
    public (DateTimeOffset? From, DateTimeOffset? To) TimeRange()
    {
        var from = Time(FromKey);
        var to = Time(ToKey);
        if (from is { } start && to is { } end && start >= end)
        {
            Add(FromKey, ConfigErrorCodes.InvalidValue, TimeRangeMessage);
        }

        return (from, to);
    }

    public void Add(string name, string code, string message) =>
        Errors.Add(new ProblemError { Path = "query." + name, Code = code, Message = message });

    /// <summary>
    /// RFC 3339 date-time: <c>yyyy-MM-ddTHH:mm:ss[.kesir](Z|±hh:mm)</c>. <c>T</c> ve <c>Z</c> büyük harftir; kesir 1–7
    /// basamaktır; sapmasız (yerel) zaman, boşluk ve artık saniye reddedilir.
    /// </summary>
    internal static bool TryParseTime(string text, out DateTimeOffset value)
    {
        // Biçimdeki ".F" noktayı isteğe bağlı kılar ama noktadan sonra rakamsız metni de kabul ederdi.
        var dot = text.IndexOf('.', StringComparison.Ordinal);
        if (dot >= 0 && (dot + 1 >= text.Length || !char.IsAsciiDigit(text[dot + 1])))
        {
            value = default;
            return false;
        }

        return DateTimeOffset.TryParseExact(text, TimeFormats, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal, out value);
    }
}
