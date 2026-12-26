using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Deployments;
using AiConvertor.Console.Api;
using AiConvertor.Console.Components.Shared;
using AiConvertor.Console.Text;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Components.Pages.Deployments;

/// <summary>
/// Etkin revizyonun rota çakışmaları (T-M10-09 Tasarım 3; FR-1.3, K-040 (i)): kaybeden ve kazanan proxy kimlikleri ve
/// endpoint'lerin JSON yolları. Rapor her istekte <c>GET /v1/environments/{ad}/route-conflicts</c> ile okunur. Dört
/// görünüm vardır: dağıtım yok (<c>revision</c> 0), çakışma yok, liste ve hata. Ortam yoksa sayfa 404'tür.
/// </summary>
/// <remarks>
/// "Çakışma yok" yalnız başarıyla okunan ve hem toplamı hem listesi boş olan raporda görünür (fail-closed): sunucu
/// revizyonu okuyamayınca boş liste değil, 500 ERR-600 döner.
/// </remarks>
public partial class RouteConflicts
{
    /// <summary>Ortamın adı (yol parametresi).</summary>
    [Parameter]
    public string EnvironmentName { get; set; } = "";

    [Inject]
    private NavigationManager Navigation { get; set; } = default!;

    private bool Valid { get; set; }

    private RouteConflictReport? Report { get; set; }

    private ApiResponse? Failure { get; set; }

    /// <summary>Sayının etiketi: liste kesilmişse bunu söyler. Dağıtım sayfasının uyarı paneli de kullanır.</summary>
    internal static string CountLabel(ConsoleText text, int shown, int total) =>
        shown < total ? text["route_conflicts.truncated"] : text["route_conflicts.total"];

    /// <summary>Toplam sayı; liste kesilmişse <c>gösterilen / toplam</c>.</summary>
    internal static string Count(int shown, int total) => shown < total
        ? ConsoleFormat.Number(shown) + " / " + ConsoleFormat.Number(total)
        : ConsoleFormat.Number(shown);

    protected override async Task OnInitializedAsync()
    {
        Valid = JsonEditor.IsPathSegment(EnvironmentName);
        if (!Valid)
        {
            Navigation.NotFound();
            return;
        }

        var response = await Api.GetAsync(ApiPath.Format("/v1/environments/{0}/route-conflicts", EnvironmentName),
            ManagementJsonContext.Client.RouteConflictReport, Aborted);
        if (response.Value is { } report)
        {
            Report = report;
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

    private string ResultsLink(long revision) =>
        ApiPath.Format("/console/environments/{0}/revisions/{1}", EnvironmentName, ConsoleFormat.Number(revision));
}
