using AiConvertor.Console.Api;
using AiConvertor.Console.Components.Shared;

namespace AiConvertor.Console.Components.Pages.Policies;

/// <summary>
/// Sistem geneli hata şablonları (T-M8-09 Tasarım 5; FR-4.6, FR-17.5): güncelleme modunda <see cref="JsonEditor"/>.
/// Sözlük her istekte <c>GET /v1/error-messages</c> ile okunur; ilk ETag GET'in döndüğü başlangıç ETag'idir (hiç
/// yazılmamış ayarda <c>"0"</c>). Silme yoktur. Okuma hatası hata görünümüdür.
/// </summary>
/// <remarks>
/// Düzenleyici sözlük okunurken de render edilir: statik SSR, POST'ta gönderilen formu render'dan sonra arar
/// (<c>EnvironmentDetail</c> ile aynı kural).
/// </remarks>
public partial class ErrorMessages
{
    private const string ResourcePath = "/v1/error-messages";

    private bool Loading { get; set; } = true;

    private ApiResponse? Setting { get; set; }

    private ApiResponse? Failure { get; set; }

    protected override async Task OnInitializedAsync()
    {
        var response = await Api.SendAsync(ApiMethod.Get, ResourcePath, null, Aborted);
        Loading = false;
        if (response.IsSuccess)
        {
            Setting = response;
        }
        else
        {
            Failure = response;
        }
    }
}
