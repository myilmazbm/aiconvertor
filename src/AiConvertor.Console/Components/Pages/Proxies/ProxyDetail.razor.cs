using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Environments;
using AiConvertor.Console.Api;
using AiConvertor.Console.Components.Shared;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Components.Pages.Proxies;

/// <summary>
/// Proxy'nin sayfası (T-M8-09 Tasarım 1, 2, 4; FR-1.4, FR-20.6): <see cref="ProxyMetadataView"/>, güncelleme modunda
/// <see cref="JsonEditor"/> (silmeden sonra <c>/console/proxies</c>) ve proxy key bölümü. Taslak her istekte
/// <c>GET /v1/proxies/{id}</c> ile okunur. Proxy yoksa ya da kimlik bir yol parçası olamıyorsa sayfa 404'tür; öteki
/// okuma hatası hata görünümüdür.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>Proxy key bölümü ortamları (<c>GET /v1/environments</c>) <c>?environment=&lt;ad&gt;</c> bağlantılarıyla listeler
/// ve seçili ortamın <see cref="ProxyKeyPanel"/>'ini gösterir. Formlar sayfanın adresine, sorguyla gönderilir.</item>
/// <item>Düzenleyici ve panel taslak okunurken de render edilir. Statik SSR, POST'ta gönderilen formu render'dan sonra
/// arar; oturumu düşmüş POST'ta okuma 401 alır ve render kesilir. Form ilk render'da var olduğu için yanıt 400 değil,
/// girişe yönlendirmedir (docs/konsol.md "Oturum").</item>
/// </list>
/// </remarks>
public partial class ProxyDetail
{
    /// <summary>Proxy'nin kimliği (yol parametresi).</summary>
    [Parameter]
    public string ProxyId { get; set; } = "";

    [SupplyParameterFromQuery(Name = "environment")]
    private string? Environment { get; set; }

    [Inject]
    private NavigationManager Navigation { get; set; } = default!;

    private bool Loading { get; set; } = true;

    private ApiResponse? Definition { get; set; }

    private ApiResponse? Failure { get; set; }

    private IReadOnlyList<EnvironmentSummary>? Environments { get; set; }

    private ApiResponse? EnvironmentFailure { get; set; }

    private string ResourcePath => ApiPath.Format("/v1/proxies/{0}", ProxyId);

    protected override async Task OnInitializedAsync()
    {
        if (!JsonEditor.IsPathSegment(ProxyId))
        {
            Loading = false;
            Navigation.NotFound();
            return;
        }

        var response = await Api.SendAsync(ApiMethod.Get, ResourcePath, null, Aborted);
        Loading = false;
        if (response.Status == StatusCodes.Status404NotFound)
        {
            Navigation.NotFound();
            return;
        }

        if (!response.IsSuccess)
        {
            Failure = response;
            return;
        }

        Definition = response;
        var environments = await Api.GetAsync("/v1/environments",
            ManagementJsonContext.Client.ResourceListEnvironmentSummary, Aborted);
        if (environments.Value is { } list)
        {
            Environments = list.Items;
        }
        else
        {
            EnvironmentFailure = environments;
        }
    }

    private static string KeyLink(string environment) => "?environment=" + Uri.EscapeDataString(environment);
}
