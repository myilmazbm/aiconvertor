using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Workers;
using AiConvertor.Console.Api;
using AiConvertor.Console.Components.Shared;
using AiConvertor.Console.Text;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Components.Pages.Deployments;

/// <summary>
/// Bir revizyonun Worker bazında dağıtım sonucu (T-M8-10 Tasarım 4; FR-12.5, MR-14): toplu durum ve Worker tablosu
/// (kimlik, ad, adres, sonuç, kod, rapor zamanı, süre ms). Sonuç her istekte
/// <c>GET /v1/environments/{ad}/revisions/{n}/workers</c> ile okunur. Toplu durum <c>pending</c> iken
/// <see cref="RefreshMeta"/> sayfayı 2 sn'de bir, en çok <see cref="RefreshLimit"/> kez yeniler; <c>succeeded</c>,
/// <c>failed</c> ve bilinmeyen durumda yenileme yoktur. Ortam ya da revizyon yoksa sayfa 404'tür.
/// </summary>
/// <remarks>
/// Durum ve sonuç etiketleri katalogdadır (<see cref="StatusPrefix"/>, <see cref="ResultPrefix"/>; dinamik önekler).
/// İstemci gevşek okur (K-004): katalogda olmayan değer veri olarak ham gösterilir.
/// </remarks>
public partial class RevisionResults
{
    /// <summary>Toplu durum etiketlerinin katalog öneki (<see cref="WorkerDeploymentStatuses"/>).</summary>
    internal const string StatusPrefix = "deployment.status.";

    /// <summary>Worker sonucu etiketlerinin katalog öneki (<see cref="WorkerDeploymentResults"/>).</summary>
    internal const string ResultPrefix = "worker.result.";

    /// <summary>Bekleyen sonucun en çok yenileme sayısı (2 sn aralıkla ≈ 2 dk).</summary>
    internal const int RefreshLimit = 60;

    /// <summary>Ortamın adı (yol parametresi).</summary>
    [Parameter]
    public string EnvironmentName { get; set; } = "";

    /// <summary>Revizyon numarası (yol parametresi).</summary>
    [Parameter]
    public long Revision { get; set; }

    [Inject]
    private NavigationManager Navigation { get; set; } = default!;

    private bool Valid { get; set; }

    private RevisionWorkerResults? Results { get; set; }

    private ApiResponse? Failure { get; set; }

    private bool Pending =>
        string.Equals(Results?.Status, WorkerDeploymentStatuses.Pending, StringComparison.Ordinal);

    private string SelfPath =>
        ApiPath.Format("/console/environments/{0}/revisions/{1}", EnvironmentName, ConsoleFormat.Number(Revision));

    /// <summary>
    /// <paramref name="prefix"/> + <paramref name="value"/> anahtarının seçili dildeki metni; anahtar katalogda yoksa
    /// değerin kendisi (bilinmeyen değer veridir).
    /// </summary>
    internal static string Label(ConsoleText text, string prefix, string value) =>
        ConsoleText.Catalog(text.Culture).TryGetValue(prefix + value, out var label) ? label : value;

    protected override async Task OnInitializedAsync()
    {
        Valid = JsonEditor.IsPathSegment(EnvironmentName);
        if (!Valid)
        {
            Navigation.NotFound();
            return;
        }

        var response = await Api.GetAsync(
            ApiPath.Format("/v1/environments/{0}/revisions/{1}/workers", EnvironmentName, ConsoleFormat.Number(Revision)),
            ManagementJsonContext.Client.RevisionWorkerResults, Aborted);
        if (response.Value is { } results)
        {
            Results = results;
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

    private static string Time(DateTimeOffset? value) => value is { } time ? ConsoleFormat.Time(time) : "";

    private static string Number(long? value) => value is { } number ? ConsoleFormat.Number(number) : "";
}
