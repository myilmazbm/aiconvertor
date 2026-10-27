using AiConvertor.Console.Api;
using AiConvertor.Console.Components.Shared;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Components.Pages.Environments;

/// <summary>
/// Ortamın tanımı (T-M8-08 Tasarım 1, 4; FR-20, FR-20.6): <see cref="EnvironmentNav"/> ve güncelleme modunda
/// <see cref="JsonEditor"/>. Tanım her istekte <c>GET /v1/environments/{ad}</c> ile okunur; düzenleyici kanonik metni
/// ve ETag'i alır. Silmeden sonra ortam listesine (<c>/console</c>) gidilir. Ortam yoksa ya da ad bir yol parçası
/// olamıyorsa sayfa 404'tür; öteki okuma hatası hata görünümüdür.
/// </summary>
/// <remarks>
/// Düzenleyici tanım okunurken de render edilir. Statik SSR, POST'ta gönderilen formu render'dan sonra arar. Oturumu
/// düşmüş POST'ta okuma 401 alır ve render kesilir; form ilk render'da var olduğu için yanıt 400 değil, girişe
/// yönlendirmedir (docs/konsol.md "Oturum").
/// </remarks>
public partial class EnvironmentDetail
{
    /// <summary>Ortamın adı (yol parametresi).</summary>
    [Parameter]
    public string EnvironmentName { get; set; } = "";

    [Inject]
    private NavigationManager Navigation { get; set; } = default!;

    private bool Loading { get; set; } = true;

    private ApiResponse? Definition { get; set; }

    private ApiResponse? Failure { get; set; }

    private string ResourcePath => ApiPath.Format("/v1/environments/{0}", EnvironmentName);

    protected override async Task OnInitializedAsync()
    {
        if (!JsonEditor.IsPathSegment(EnvironmentName))
        {
            Loading = false;
            Navigation.NotFound();
            return;
        }

        var response = await Api.SendAsync(ApiMethod.Get, ResourcePath, null, Aborted);
        Loading = false;
        if (response.IsSuccess)
        {
            Definition = response;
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
}
