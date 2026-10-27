using System.Buffers;
using System.Globalization;
using System.Net;
using AiConvertor.Core.Security;

namespace AiConvertor.Core.Sync;

/// <summary>
/// Trafik logu gönderiminin kurallarının tek kaynağı (docs/senkron-protokolu.md "Log gönderimi", K-036 (b), (c)). İki
/// kural ayrıdır: yapısal kural (<see cref="IsValidBatch"/>; CP ihlalde 400 döner) ve kayıt kuralı
/// (<see cref="IsValidRecord"/>; CP uymayan kaydı atlar ve sayar). Böylece istemcinin denetlediği tek bir alan komşu
/// kayıtları düşüremez. Saat penceresi (<see cref="SyncProtocol.MaxLogRecordAge"/>,
/// <see cref="SyncProtocol.MaxLogClockSkew"/>) CP saatine bağlıdır ve alım kuralındadır. Null argüman dışında istisna
/// fırlatılmaz.
/// </summary>
public static class TrafficLogRules
{
    // DateTimeOffset.MaxValue'nun Unix milisaniyesi: daha büyük at değeri tarihe çevrilemez.
    private const long MaxUnixMilliseconds = 253_402_300_799_999;
    private const int MaxTokenLength = 128;
    private const int MaxAttempts = 100;
    private const string ErrorCodePrefix = "ERR-";
    private const int ErrorCodeDigits = 3;
    private const int TraceIdLength = 32;
    private const string Skipped = "skipped";

    // En uzun kanonik IP metni 50 karakterdir: 39 karakterlik IPv6 ve "%4294967295" kapsamı. Sınır uzun girdiyi
    // ayrıştırmadan önce keser.
    private const int MaxClientIpLength = 64;

    // RFC 9110 §5.6.2 tchar.
    private static readonly SearchValues<char> TokenChars = SearchValues.Create(
        "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");

    private static readonly SearchValues<char> LowerHexChars = SearchValues.Create("0123456789abcdef");

    private static readonly SearchValues<char> IpAddressChars = SearchValues.Create("0123456789abcdef.:");

    /// <summary>Span türleri: <c>request_policy</c>, <c>backend_request_policy</c>, <c>upstream</c>, <c>response_policy</c>, <c>error_policy</c>.</summary>
    public static IReadOnlyList<string> SpanKinds { get; } =
        ["request_policy", "backend_request_policy", "upstream", "response_policy", "error_policy"];

    /// <summary>Span sonuçları: <c>continue</c>, <c>rejected</c>, <c>failed</c>, <c>skipped</c>, <c>completed</c>.</summary>
    public static IReadOnlyList<string> SpanOutcomes { get; } = ["continue", "rejected", "failed", Skipped, "completed"];

    /// <summary>Atlama nedenleri (yalnız <c>skipped</c> sonucunda): <c>rejected_earlier</c>, <c>request_failed</c>.</summary>
    public static IReadOnlyList<string> SkipReasons { get; } = ["rejected_earlier", "request_failed"];

    /// <summary>
    /// Yapısal kural: <c>records</c> null değil, 1..<see cref="SyncProtocol.MaxLogRecordsPerBatch"/> öğe ve null öğe yok.
    /// Kayıtların alanları burada denetlenmez.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="batch"/> null.</exception>
    public static bool IsValidBatch(TrafficLogBatch batch)
    {
        ArgumentNullException.ThrowIfNull(batch);

        // Katı okuma required alanın null'ını reddeder, ama "records":[null] geçer ve kodla kurulan batch'te liste null
        // olabilir; istisna yerine false.
        if (batch.Records is not { Count: >= 1 and <= SyncProtocol.MaxLogRecordsPerBatch } records)
        {
            return false;
        }

        foreach (var record in records)
        {
            if (record is null)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Kayıt kuralı: <c>at</c> 1..253 402 300 799 999; <c>revision</c> ≥ 0; <c>method</c> 1..32 karakter HTTP token'ı;
    /// <c>path</c> 1..2 048 karakter ve <c>/</c> ile başlar ya da tam olarak <c>*</c>'tır; <c>status</c> 100..599;
    /// <c>duration_ms</c> sonlu ve ≥ 0; <c>correlation_id</c> 1..128 karakter 0x21–0x7E; <c>trace_id</c> 32 küçük harf
    /// hex; <c>error_code</c> null ya da <c>ERR-</c> ve 3 rakam; <c>client_ip</c> null ya da en çok 64 karakterlik
    /// kanonik IP metni (<see cref="IPAddress.ToString"/> çıktısı; kapsam kimliği yalnız rakam ve 0..4 294 967 295);
    /// <c>proxy_id</c> null ya da 1..128 karakter 0x21–0x7E; kimlik alanları null ya da <see cref="RequestIdentityRules"/>
    /// ve <see cref="CredentialFormats.IsProxyKeyClientId"/>; <c>trace</c> null ya da span kuralına uyar.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="record"/> null.</exception>
    public static bool IsValidRecord(TrafficLogMessage record)
    {
        ArgumentNullException.ThrowIfNull(record);

        return record.At is >= 1 and <= MaxUnixMilliseconds
            && record.Revision >= 0
            && IsMethod(record.Method)
            && IsPath(record.Path)
            && record.Status is >= 100 and <= 599
            && double.IsFinite(record.DurationMs) && record.DurationMs >= 0
            && IsToken(record.CorrelationId)
            && IsTraceId(record.TraceId)
            && (record.ErrorCode is null || IsErrorCode(record.ErrorCode))
            && (record.ClientIp is null || IsClientIp(record.ClientIp))
            && (record.ProxyId is null || IsToken(record.ProxyId))
            && (record.ConsumerId is null || RequestIdentityRules.IsValidId(record.ConsumerId))
            && (record.CredentialId is null || RequestIdentityRules.IsValidId(record.CredentialId))
            && (record.AuthMethod is null || RequestIdentityRules.IsValidMethod(record.AuthMethod))
            && (record.ProxyKeyClientId is null || CredentialFormats.IsProxyKeyClientId(record.ProxyKeyClientId))
            && (record.Trace is null || IsValidTrace(record.Trace));
    }

    // Span ≤ 128 ve null span yok; her span'de tür ve sonuç kümededir, atlama nedeni yalnız skipped'de ve orada zorunlu,
    // politika alanları null ya da token, süreler ≥ 0, deneme null ya da 1..100.
    private static bool IsValidTrace(TraceMessage trace)
    {
        if (trace.Spans is not { Count: <= SyncProtocol.MaxTraceSpans } spans)
        {
            return false;
        }

        foreach (var span in spans)
        {
            if (span is null
                || !Contains(SpanKinds, span.Kind)
                || !Contains(SpanOutcomes, span.Outcome)
                || (string.Equals(span.Outcome, Skipped, StringComparison.Ordinal)
                    ? !Contains(SkipReasons, span.SkipReason)
                    : span.SkipReason is not null)
                || (span.PolicyId is not null && !IsToken(span.PolicyId))
                || (span.PolicyType is not null && !IsToken(span.PolicyType))
                || span.StartMicroseconds < 0
                || span.DurationMicroseconds < 0
                || span.Attempts is < 1 or > MaxAttempts)
            {
                return false;
            }
        }

        return true;
    }

    private static bool Contains(IReadOnlyList<string> values, string? value)
    {
        foreach (var candidate in values)
        {
            if (string.Equals(candidate, value, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsMethod(string? value) =>
        value is { Length: >= 1 and <= SyncProtocol.MaxLogMethodLength } && !value.AsSpan().ContainsAnyExcept(TokenChars);

    private static bool IsPath(string? value) =>
        value is { Length: >= 1 and <= SyncProtocol.MaxLogPathLength } && (value[0] == '/' || value is "*");

    // Yazdırılabilir, boşluksuz ASCII (0x21–0x7E): korelasyon kimliği, proxy ve politika alanları.
    private static bool IsToken(string? value) =>
        value is { Length: >= 1 and <= MaxTokenLength } && !value.AsSpan().ContainsAnyExceptInRange('!', '~');

    private static bool IsTraceId(string? value) =>
        value is { Length: TraceIdLength } && !value.AsSpan().ContainsAnyExcept(LowerHexChars);

    private static bool IsErrorCode(string value) =>
        value.Length == ErrorCodePrefix.Length + ErrorCodeDigits
        && value.StartsWith(ErrorCodePrefix, StringComparison.Ordinal)
        && !value.AsSpan(ErrorCodePrefix.Length).ContainsAnyExceptInRange('0', '9');

    // Kanonik metin: IPAddress'in yazdığı biçimle aynıdır; Gateway istemci adresini böyle yazar. TryParse tek başına
    // yetmez: kapsam kimliğinde '%' sonrası serbest metni (satır sonu dahil) kabul edip yok sayar ve sayısal olmayan
    // kapsam için işletim sisteminde arayüz adı arar. Bu yüzden karakterler ayrıştırmadan önce sınırlanır. Kapsam
    // kimliği 32 bitlik işaretsizdir (IPAddress.ScopeId); aralığı aşan rakam dizisi geçersizdir (T-M7-02 devri).
    private static bool IsClientIp(string value)
    {
        if (value.Length is 0 or > MaxClientIpLength)
        {
            return false;
        }

        var text = value.AsSpan();
        var scope = text.IndexOf('%');
        var address = scope < 0 ? text : text[..scope];
        if (address.ContainsAnyExcept(IpAddressChars)
            || (scope >= 0 && !uint.TryParse(text[(scope + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out _)))
        {
            return false;
        }

        Span<char> canonical = stackalloc char[MaxClientIpLength];
        return IPAddress.TryParse(text, out var parsed)
            && parsed.TryFormat(canonical, out var written)
            && canonical[..written].SequenceEqual(text);
    }
}
