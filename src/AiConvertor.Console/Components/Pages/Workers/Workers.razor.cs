using System.Globalization;
using System.Text.Json;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Workers;
using AiConvertor.Console.Api;
using AiConvertor.Console.Components.Pages.Deployments;
using AiConvertor.Console.Components.Shared;
using AiConvertor.Console.Text;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Components.Pages.Workers;

/// <summary>
/// Ortamın Worker'ları (T-M8-10 Tasarım 5; MR-14): <c>GET …/workers</c> tablosu (kimlik, ad, durum, nedenler,
/// uygulanan ve hedef revizyon, son görülme, adres, sertifika bitişi), iptal ve kayıt token'ı formu.
/// <list type="bullet">
/// <item>Durum ve neden etiketleri katalogdadır (<see cref="StatusPrefix"/>, <see cref="ReasonPrefix"/>; dinamik
/// önekler). Katalogda olmayan değer veri olarak ham gösterilir (K-004).</item>
/// <item>İptal: satırın düğmesi <c>worker</c> alanında kimliği gönderir. Formun tek onay kutusu işaretsizse
/// <c>/v1</c> çağrılmaz. <c>DELETE …/workers/{id}</c>'nin 2xx yanıtı sorgusuz sayfaya 302'dir; öteki yanıt (ör. 404
/// ERR-603) hata görünümüdür.</item>
/// <item>Kayıt token'ı: <c>POST …/enrollment-tokens</c>; boş ömür ve boş ad gönderilmez. Token yalnız bu yanıtın
/// sayfasında bir kez gösterilir; çereze, oturuma ve forma girmez.</item>
/// </list>
/// </summary>
/// <remarks>
/// İki form da sayfa okunurken render edilir ve iptal düğmeleri tablonun çevresindeki tek formdadır. Statik SSR gönderilen
/// formu ilk render'dan sonra arar: satır başına form, Worker bu arada listeden çıkınca ve oturumu düşmüş POST'ta 400
/// verirdi.
/// </remarks>
public partial class Workers
{
    /// <summary>Worker durumu etiketlerinin katalog öneki (<see cref="WorkerStatuses"/>).</summary>
    internal const string StatusPrefix = "worker.status.";

    /// <summary>Degraded nedeni etiketlerinin katalog öneki (<see cref="WorkerStatusReasons"/>).</summary>
    internal const string ReasonPrefix = "worker.reason.";

    private const string DeleteForm = "worker-delete";
    private const string TokenForm = "worker-token";
    private const string Checked = "true";

    /// <summary>Ortamın adı (yol parametresi).</summary>
    [Parameter]
    public string EnvironmentName { get; set; } = "";

    [Inject]
    private NavigationManager Navigation { get; set; } = default!;

    [SupplyParameterFromForm(Name = "worker", FormName = DeleteForm)]
    private string? DeleteId { get; set; }

    [SupplyParameterFromForm(Name = "confirm", FormName = DeleteForm)]
    private string? Confirm { get; set; }

    [SupplyParameterFromForm(Name = "ttl_seconds", FormName = TokenForm)]
    private string? PostedTtl { get; set; }

    [SupplyParameterFromForm(Name = "worker_name", FormName = TokenForm)]
    private string? PostedWorkerName { get; set; }

    private bool Valid { get; set; }

    private IReadOnlyList<WorkerSummary>? Items { get; set; }

    private ApiResponse? Failure { get; set; }

    private string? Message { get; set; }

    private ApiResponse? TokenFailure { get; set; }

    private string? TokenMessage { get; set; }

    private EnrollmentTokenResponse? Created { get; set; }

    private string Ttl { get; set; } = "";

    private string WorkerName { get; set; } = "";

    private string SelfPath => ApiPath.Format("/console/environments/{0}/workers", EnvironmentName);

    protected override async Task OnInitializedAsync()
    {
        Valid = JsonEditor.IsPathSegment(EnvironmentName);
        if (!Valid)
        {
            Navigation.NotFound();
            return;
        }

        var response = await Api.GetAsync(ApiPath.Format("/v1/environments/{0}/workers", EnvironmentName),
            ManagementJsonContext.Client.ResourceListWorkerSummary, Aborted);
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

    private async Task DeleteAsync()
    {
        if (!string.Equals(Confirm, Checked, StringComparison.Ordinal))
        {
            Message = T["common.delete_unconfirmed"];
            return;
        }

        if (DeleteId is not { } id || !JsonEditor.IsPathSegment(id))
        {
            Message = T["workers.invalid"];
            return;
        }

        var response = await Api.SendAsync(ApiMethod.Delete,
            ApiPath.Format("/v1/environments/{0}/workers/{1}", EnvironmentName, id), null, Aborted);
        if (response.IsSuccess)
        {
            throw new NavigationException(SelfPath);
        }

        Failure = response;
    }

    private async Task CreateTokenAsync()
    {
        Ttl = PostedTtl ?? "";
        WorkerName = PostedWorkerName ?? "";
        int? ttl = null;
        if (Ttl.Length > 0)
        {
            if (!int.TryParse(Ttl, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds))
            {
                TokenMessage = T["workers.token.ttl_invalid"];
                return;
            }

            ttl = seconds;
        }

        // Aralık ve ad kuralı sunucudadır (422); konsol yalnız sayı biçimini denetler.
        var response = await Api.SendJsonAsync(ApiMethod.Post,
            ApiPath.Format("/v1/environments/{0}/enrollment-tokens", EnvironmentName),
            new EnrollmentTokenRequest { TtlSeconds = ttl, WorkerName = WorkerName.Length > 0 ? WorkerName : null },
            ManagementJsonContext.Default.EnrollmentTokenRequest, null, Aborted);
        if (response.Status != StatusCodes.Status201Created)
        {
            TokenFailure = response;
            return;
        }

        Created = JsonSerializer.Deserialize(response.Body, ManagementJsonContext.Client.EnrollmentTokenResponse)
            ?? throw new JsonException("The enrollment token response has no body.");
    }

    private string Reasons(IReadOnlyList<string> reasons) =>
        string.Join(", ", reasons.Select(reason => RevisionResults.Label(T, ReasonPrefix, reason)));

    private static string Time(DateTimeOffset? value) => value is { } time ? ConsoleFormat.Time(time) : "";

    private static string Number(long? value) => value is { } number ? ConsoleFormat.Number(number) : "";
}
