using System.Buffers;
using System.Diagnostics;
using Microsoft.Extensions.Primitives;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// W3C Trace Context <c>traceparent</c> değerinin gateway hop'u (MR-11, FR-11.5). Geçerli gelen değerin trace-id'si ve
/// flags'ı korunur, parent-id gateway için yenilenir; aksi halde yeni bir trace başlatılır. Ayrıştırma elle yapılır;
/// istek yolunda regex yoktur.
/// </summary>
internal static class TraceContext
{
    // "00-" + 32 hex trace-id + "-" + 16 hex parent-id + "-" + 2 hex flags.
    private const int Length = 55;
    private const int TraceIdStart = 3;
    private const int TraceIdLength = 32;
    private const int ParentIdStart = 36;
    private const int ParentIdLength = 16;
    private const int FlagsStart = 53;

    // Büyük harf hex W3C'de geçersizdir; kabul edilseydi aynı trace iki farklı yazımla loglara düşerdi.
    private static readonly SearchValues<char> LowerHex = SearchValues.Create("0123456789abcdef");

    /// <summary>
    /// Backend'e iletilecek <c>traceparent</c> değerini üretir. Continued, gelen değerin geçerli olduğunu ve trace'in
    /// sürdürüldüğünü gösterir.
    /// </summary>
    public static (string TraceParent, bool Continued) Create(StringValues traceparent)
    {
        Span<char> buffer = stackalloc char[Length];
        "00-".CopyTo(buffer);
        buffer[TraceIdStart + TraceIdLength] = '-';
        buffer[ParentIdStart + ParentIdLength] = '-';

        Span<byte> bytes = stackalloc byte[16];
        ActivitySpanId.CreateRandom().CopyTo(bytes[..8]);
        WriteHex(bytes[..8], buffer.Slice(ParentIdStart, ParentIdLength));

        if (traceparent.Count == 1 && IsValid(traceparent[0]))
        {
            var incoming = traceparent[0].AsSpan();
            incoming.Slice(TraceIdStart, TraceIdLength).CopyTo(buffer[TraceIdStart..]);
            incoming[FlagsStart..].CopyTo(buffer[FlagsStart..]);
            return (new string(buffer), true);
        }

        ActivityTraceId.CreateRandom().CopyTo(bytes);
        WriteHex(bytes, buffer.Slice(TraceIdStart, TraceIdLength));
        "01".CopyTo(buffer[FlagsStart..]);
        return (new string(buffer), false);
    }

    private static bool IsValid(string? value)
    {
        if (value is null
            || value.Length != Length
            || !value.StartsWith("00-", StringComparison.Ordinal)
            || value[TraceIdStart + TraceIdLength] != '-'
            || value[ParentIdStart + ParentIdLength] != '-')
        {
            return false;
        }

        var span = value.AsSpan();
        var traceId = span.Slice(TraceIdStart, TraceIdLength);
        var parentId = span.Slice(ParentIdStart, ParentIdLength);
        return IsLowerHex(traceId)
            && IsLowerHex(parentId)
            && IsLowerHex(span[FlagsStart..])
            && traceId.ContainsAnyExcept('0')
            && parentId.ContainsAnyExcept('0');
    }

    private static bool IsLowerHex(ReadOnlySpan<char> span) => !span.ContainsAnyExcept(LowerHex);

    private static void WriteHex(ReadOnlySpan<byte> bytes, Span<char> destination)
    {
        // Hedef, bayt sayısının tam iki katıdır; yazım bu yüzden başarısız olamaz.
        Convert.TryToHexStringLower(bytes, destination, out _);
    }
}
