using AiConvertor.Api.Contracts.Problems;
using AiConvertor.Console.Hosting;
using AiConvertor.Console.Text;
using Microsoft.AspNetCore.Components;

namespace AiConvertor.Console.Components.Shared;

/// <summary>
/// Bir <c>/v1</c> hata yanıtının görünümü (T-M8-07 Tasarım 8; FR-20.8). Başlık katalogdandır: <c>error.&lt;kod&gt;</c>
/// (kod küçük harfle, ör. <c>error.err-602</c>); katalogda olmayan kodda ve problem gövdesiz yanıtta durum kodunun
/// hata sayfası metni (<c>error.page.&lt;durum&gt;</c>). Ardından kod, <c>detail</c>, <c>errors[]</c> tablosu (path,
/// code, message, proxy_id, policy_id) ve korelasyon kimliği gelir. API'nin İngilizce iletileri veridir; kodlanarak
/// gösterilir.
/// </summary>
public partial class ProblemView
{
    /// <summary>Kod başlıklarının katalog öneki (<see cref="ConsoleText.DynamicPrefixes"/>).</summary>
    internal const string TitlePrefix = "error.err-";

    /// <summary>Yanıtın HTTP durumu.</summary>
    [Parameter]
    [EditorRequired]
    public int Status { get; set; }

    /// <summary>Yanıtın problem gövdesi; gövde problem JSON'u değilse null.</summary>
    [Parameter]
    public ProblemBody? Problem { get; set; }

    /// <summary>Problem kodunun başlık anahtarı (ör. <c>ERR-602</c> → <c>error.err-602</c>).</summary>
    internal static string TitleKey(string code)
    {
        ArgumentNullException.ThrowIfNull(code);
        return "error." + code.ToLowerInvariant();
    }

    private string Title =>
        Problem is { } problem && ConsoleText.Catalog(T.Culture).TryGetValue(TitleKey(problem.Code), out var title)
            ? title
            : T[ConsoleExceptionMiddleware.PageTextKey(Status)];

    private bool HasDetail => !string.IsNullOrEmpty(Problem?.Detail);

    private IReadOnlyList<ProblemError> Errors => Problem?.Errors ?? [];
}
