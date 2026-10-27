using System.Globalization;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Common;
using AiConvertor.Api.Contracts.Deployments;
using AiConvertor.Console.Api;
using AiConvertor.Console.Components.Shared;
using AiConvertor.Console.Text;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Components.Pages.Deployments;

/// <summary>
/// Ortamın revizyon geçmişi (T-M8-10 Tasarım 2; FR-12.3, FR-12.4): <c>GET …/revisions?limit=20&amp;before=</c> ile
/// en yeni önce, 20'şerli sayfalar. Satır revizyonu (sonuç sayfasına bağlantı), eylemi, proxy'yi, kaynak revizyonu,
/// açıklamayı, keep işaretini, zamanı ve kişiyi gösterir.
/// <list type="bullet">
/// <item>Satırın keep düğmesi <c>PUT …/revisions/{n}/keep</c> yazar (<c>keep</c> işaretler, <c>unkeep</c> kaldırır);
/// başarıda liste yeniden okunur.</item>
/// <item>Silme: satırın düğmesi <c>delete</c> alanında revizyonu gönderir. Formun tek onay kutusu işaretsizse
/// <c>/v1</c> çağrılmaz. 2xx yanıt aynı sayfaya (sorgusuyla) 302'dir; öteki yanıt (ör. 409 ERR-609
/// <c>revision_active</c>, <c>revision_kept</c>) hata görünümüdür.</item>
/// <item>Rollback bağlantısı dağıtım formunu eylem ve hedef revizyonla doldurur
/// (<c>…/deployment?action=rollback&amp;target=&lt;n&gt;</c>).</item>
/// </list>
/// </summary>
/// <remarks>
/// Düğmeler tablonun çevresindeki tek formdadır (<c>revision-action</c>) ve form sayfa okunurken de render edilir.
/// Statik SSR gönderilen formu ilk render'dan sonra arar: satır başına form, satır bu arada listeden çıkınca (silindi ya
/// da yeni dağıtım onu sayfadan itti) ve oturumu düşmüş POST'ta 400 verirdi.
/// </remarks>
public partial class Revisions
{
    /// <summary>Sayfa boyu (<c>limit</c>).</summary>
    internal const int PageSize = 20;

    private const string ActionForm = "revision-action";
    private const string Checked = "true";

    /// <summary>Ortamın adı (yol parametresi).</summary>
    [Parameter]
    public string EnvironmentName { get; set; } = "";

    [Inject]
    private NavigationManager Navigation { get; set; } = default!;

    [SupplyParameterFromQuery(Name = "before")]
    private string? Before { get; set; }

    [SupplyParameterFromForm(Name = "keep", FormName = ActionForm)]
    private string? KeepRevision { get; set; }

    [SupplyParameterFromForm(Name = "unkeep", FormName = ActionForm)]
    private string? UnkeepRevision { get; set; }

    [SupplyParameterFromForm(Name = "delete", FormName = ActionForm)]
    private string? DeleteRevision { get; set; }

    [SupplyParameterFromForm(Name = "confirm", FormName = ActionForm)]
    private string? Confirm { get; set; }

    private bool Valid { get; set; }

    private IReadOnlyList<RevisionSummary>? Items { get; set; }

    private ApiResponse? Failure { get; set; }

    private string? Message { get; set; }

    private string SelfPath => ApiPath.Format("/console/environments/{0}/revisions", EnvironmentName);

    protected override async Task OnInitializedAsync()
    {
        Valid = JsonEditor.IsPathSegment(EnvironmentName);
        if (!Valid)
        {
            Navigation.NotFound();
            return;
        }

        await LoadAsync();
    }

    private async Task SubmitAsync()
    {
        if (DeleteRevision is not null)
        {
            await DeleteAsync(DeleteRevision);
        }
        else if ((KeepRevision ?? UnkeepRevision) is { } revision)
        {
            await KeepAsync(revision, KeepRevision is not null);
        }
    }

    private async Task KeepAsync(string revision, bool keep)
    {
        if (Canonical(revision) is not { } number)
        {
            Message = T["revisions.invalid"];
            return;
        }

        var response = await Api.SendJsonAsync(ApiMethod.Put,
            ApiPath.Format("/v1/environments/{0}/revisions/{1}/keep", EnvironmentName, number),
            new RevisionKeepRequest { Keep = keep }, ManagementJsonContext.Default.RevisionKeepRequest, null, Aborted);
        if (!response.IsSuccess)
        {
            Failure = response;
            return;
        }

        Message = T["revisions.keep_saved"];
        await LoadAsync();
    }

    private async Task DeleteAsync(string revision)
    {
        if (!string.Equals(Confirm, Checked, StringComparison.Ordinal))
        {
            Message = T["common.delete_unconfirmed"];
            return;
        }

        if (Canonical(revision) is not { } number)
        {
            Message = T["revisions.invalid"];
            return;
        }

        var response = await Api.SendAsync(ApiMethod.Delete,
            ApiPath.Format("/v1/environments/{0}/revisions/{1}", EnvironmentName, number), null, Aborted);
        if (response.IsSuccess)
        {
            throw new NavigationException(new Uri(Navigation.Uri).PathAndQuery);
        }

        Failure = response;
    }

    // before sunucuya olduğu gibi (kaçışlı) gider: sayı olmayan ya da aralık dışı değer 422 hata görünümüdür.
    private async Task LoadAsync()
    {
        var path = ApiPath.Format("/v1/environments/{0}/revisions", EnvironmentName) + "?limit="
            + ConsoleFormat.Number(PageSize) + (Before is null ? "" : "&before=" + Uri.EscapeDataString(Before));
        var response = await Api.GetAsync(path, ManagementJsonContext.Client.ResourceListRevisionSummary, Aborted);
        if (response.Value is { } list)
        {
            Items = list.Items;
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

    // Düğmenin değeri revizyon numarasıdır; ondalık, işaretsiz tam sayı değilse /v1 çağrılmaz.
    private static string? Canonical(string revision) =>
        long.TryParse(revision, NumberStyles.None, CultureInfo.InvariantCulture, out var number)
            ? ConsoleFormat.Number(number)
            : null;

    private string ResultsLink(string revision) =>
        ApiPath.Format("/console/environments/{0}/revisions/{1}", EnvironmentName, revision);

    private string RollbackLink(string revision) =>
        ApiPath.Format("/console/environments/{0}/deployment", EnvironmentName) + "?action=" + DeploymentActions.Rollback
        + "&target=" + revision;

    private string OlderLink(long revision) => SelfPath + "?before=" + ConsoleFormat.Number(revision);

    private static string Number(long? value) => value is { } number ? ConsoleFormat.Number(number) : "";
}
