using AiConvertor.Api.Contracts.Logs;
using AiConvertor.Console.Text;
using Microsoft.AspNetCore.Components;

namespace AiConvertor.Console.Components.Shared;

/// <summary>
/// İzlenen bir isteğin zaman çizelgesi (T-M8-11 Tasarım 5; FR-11.5 çekirdeği): sunucuda üretilen SVG. Her span bir
/// satırdır: üstte etiket (<c>&lt;text&gt;</c>), altta çubuk (<c>&lt;rect&gt;</c>). Çubuğun <c>x</c>'i span'in
/// başlangıcı, genişliği süresidir (mikro saniye); ikisi de toplam süreye göre <see cref="Width"/> birime ölçeklenir.
/// <list type="bullet">
/// <item>Toplam süre isteğin süresi (<see cref="DurationMs"/> × 1 000) ile en geç biten span'in sonundan büyük
/// olanıdır, en az 1 µs'dir. Böylece hiçbir çubuk çizimin dışına taşmaz.</item>
/// <item>Etiket span türü, politika tipi ve kimliği, sonuç, atlama nedeni, deneme, başlangıç ve süredir. Tür, sonuç ve
/// atlama nedeni katalogdandır (<c>trace.kind.</c>, <c>trace.outcome.</c>, <c>trace.skip.</c>; kaynakları
/// <c>TrafficLogRules.SpanKinds</c>, <c>SpanOutcomes</c>, <c>SkipReasons</c>). Katalogda olmayan değer veri olarak ham
/// gösterilir (K-004).</item>
/// <item><c>truncated</c> izde (span sınırı aşıldı) <c>trace.truncated</c> notu görünür.</item>
/// </list>
/// SVG'ye <c>xmlns</c> yazılmaz; satır içi stil ve JS yoktur (CSP, K-037 (e)). Span başına tam bir <c>&lt;rect&gt;</c>
/// vardır; arka plan dikdörtgeni çizilmez.
/// </summary>
public partial class TraceTimeline
{
    /// <summary>Çizimin genişliği (SVG birimi); çubuklar bu genişliğe ölçeklenir.</summary>
    internal const int Width = 1000;

    /// <summary>Bir span satırının yüksekliği (SVG birimi).</summary>
    internal const int RowHeight = 40;

    /// <summary>Çubuğun yüksekliği (SVG birimi).</summary>
    internal const int BarHeight = 12;

    private const int TextBaseline = 16;
    private const int BarTop = 22;
    private const string Separator = " · ";

    /// <summary>Kaydın izi (<c>trace</c>).</summary>
    [Parameter]
    [EditorRequired]
    public TrafficLogTrace Trace { get; set; } = default!;

    /// <summary>Kaydın toplam süresi (milisaniye); ölçeğin alt sınırıdır.</summary>
    [Parameter]
    public double DurationMs { get; set; }

    private IReadOnlyList<SpanRow> Rows { get; set; } = [];

    private string ViewBox =>
        "0 0 " + ConsoleFormat.Number(Width) + " " + ConsoleFormat.Number((long)Rows.Count * RowHeight);

    private static string BarHeightText => ConsoleFormat.Number(BarHeight);

    /// <summary>Bir span'in çizim değerleri; sayılar değişmez kültürle yazılmıştır.</summary>
    internal readonly record struct SpanRow(string Label, string X, string Width, string TextY, string BarY);

    /// <summary>İzin satırları, span sırasıyla.</summary>
    internal static IReadOnlyList<SpanRow> Layout(ConsoleText text, TrafficLogTrace trace, double durationMs)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(trace);
        var total = Total(trace.Spans, durationMs);
        var rows = new List<SpanRow>(trace.Spans.Count);
        for (var i = 0; i < trace.Spans.Count; i++)
        {
            var span = trace.Spans[i];
            var top = (long)i * RowHeight;
            rows.Add(new SpanRow(Label(text, span), Scale(span.StartMicroseconds, total),
                Scale(span.DurationMicroseconds, total), ConsoleFormat.Number(top + TextBaseline),
                ConsoleFormat.Number(top + BarTop)));
        }

        return rows;
    }

    /// <summary>
    /// Ölçeğin toplam süresi (µs): <paramref name="durationMs"/> × 1 000, en geç biten span'in sonu ve 1'in en büyüğü.
    /// </summary>
    internal static double Total(IReadOnlyList<TrafficLogSpan> spans, double durationMs)
    {
        var total = double.IsFinite(durationMs) ? Math.Max(1d, durationMs * 1_000d) : 1d;
        foreach (var span in spans)
        {
            total = Math.Max(total, (double)span.StartMicroseconds + span.DurationMicroseconds);
        }

        return total;
    }

    /// <summary>
    /// <paramref name="microseconds"/>'ın <see cref="Width"/>'e ölçekli değeri, iki ondalığa yuvarlanmış ve [0,
    /// <see cref="Width"/>] aralığında (ör. 1 000 µs'lik toplamda 250 → <c>250</c>).
    /// </summary>
    internal static string Scale(long microseconds, double total) =>
        ConsoleFormat.Number(Math.Clamp(Math.Round(microseconds * (double)Width / total, 2), 0d, Width));

    /// <summary>Span'in etiketi: tür, politika, sonuç, atlama nedeni, deneme, başlangıç ve süre.</summary>
    internal static string Label(ConsoleText text, TrafficLogSpan span)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(span);
        var parts = new List<string>(7) { KindLabel(text, span.Kind) };
        if (Policy(span) is { } policy)
        {
            parts.Add(policy);
        }

        parts.Add(OutcomeLabel(text, span.Outcome));
        if (span.SkipReason is { } reason)
        {
            parts.Add(SkipLabel(text, reason));
        }

        if (span.Attempts is { } attempts)
        {
            parts.Add(text["trace.attempts"] + " " + ConsoleFormat.Number(attempts));
        }

        parts.Add(text["trace.start"] + " " + Microseconds(text, span.StartMicroseconds));
        parts.Add(text["trace.duration"] + " " + Microseconds(text, span.DurationMicroseconds));
        return string.Join(Separator, parts);
    }

    /// <summary>Span türünün etiketi; bilinmeyen tür ham döner.</summary>
    internal static string KindLabel(ConsoleText text, string kind) => kind switch
    {
        "request_policy" => text["trace.kind.request_policy"],
        "backend_request_policy" => text["trace.kind.backend_request_policy"],
        "upstream" => text["trace.kind.upstream"],
        "response_policy" => text["trace.kind.response_policy"],
        "error_policy" => text["trace.kind.error_policy"],
        _ => kind,
    };

    /// <summary>Span sonucunun etiketi; bilinmeyen sonuç ham döner.</summary>
    internal static string OutcomeLabel(ConsoleText text, string outcome) => outcome switch
    {
        "continue" => text["trace.outcome.continue"],
        "rejected" => text["trace.outcome.rejected"],
        "failed" => text["trace.outcome.failed"],
        "skipped" => text["trace.outcome.skipped"],
        "completed" => text["trace.outcome.completed"],
        _ => outcome,
    };

    /// <summary>Atlama nedeninin metni; bilinmeyen neden ham döner.</summary>
    internal static string SkipLabel(ConsoleText text, string reason) => reason switch
    {
        "rejected_earlier" => text["trace.skip.rejected_earlier"],
        "request_failed" => text["trace.skip.request_failed"],
        _ => reason,
    };

    protected override void OnParametersSet()
    {
        ArgumentNullException.ThrowIfNull(Trace);
        Rows = Layout(T, Trace, DurationMs);
    }

    private static string? Policy(TrafficLogSpan span) => (span.PolicyType, span.PolicyId) switch
    {
        ({ } type, { } id) => type + " (" + id + ")",
        ({ } type, null) => type,
        (null, { } id) => id,
        _ => null,
    };

    private static string Microseconds(ConsoleText text, long value) =>
        ConsoleFormat.Number(value) + " " + text["trace.microseconds"];
}
