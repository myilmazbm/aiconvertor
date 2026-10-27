using System.Text.Json;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Environments;
using AiConvertor.Console.Api;
using AiConvertor.Console.Session;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Components.Shared;

/// <summary>
/// Bir ortamın izleme oturumu (T-M8-11 Tasarım 3; FR-11.5 çekirdeği, K-036 (e)): durum, başlatma ve durdurma. Log ve
/// test konsolu sayfalarında görünür.
/// <list type="bullet">
/// <item>Durum her istekte <c>GET …/tracing</c> ile okunur: etkin ya da kapalı; son oturumun proxy'si, başlangıcı,
/// bitişi ve başlatanı. Ortam yoksa (404) sayfa 404'tür.</item>
/// <item>Başlatma formu (<c>tracing-start</c>): isteğe bağlı proxy (<c>proxy_id</c>; boş seçenek bütün proxy'lerdir) →
/// <c>PUT …/tracing</c>. Yanıtın durumu panelde görünür.</item>
/// <item>Durdurma formu (<c>tracing-stop</c>): <c>DELETE …/tracing</c>; 2xx'ten sonra durum yeniden okunur.</item>
/// <item>Öteki yanıt (ör. 422 ERR-602 <c>unknown_proxy</c>, 403 ERR-702) hata görünümüdür.</item>
/// </list>
/// </summary>
/// <remarks>
/// İki form da her render'da görünür: statik SSR gönderilen formu render'dan sonra arar ve bulamazsa yanıt 400'dür.
/// Formların işleyicisi <c>ConsolePage</c>'in olay denetiminden geçmez; oturumu düşmüş gönderimde durum okuması 401
/// alır, oturumu kapatır ve girişe yönlendirir. Statik SSR işleyiciyi bu render'dan sonra yine çağırır; bu yüzden
/// işleyici oturumu kendisi denetler ve oturum yoksa yazma yapmadan girişe yönlendirir. İzleme Worker'lara eşzamansız
/// ulaşır; panel yalnız kontrol düzleminin oturumunu gösterir.
/// </remarks>
public partial class TracingPanel
{
    private const string StartForm = "tracing-start";
    private const string StopForm = "tracing-stop";

    /// <summary>Ortamın adı (kaçışsız); sayfa onu <see cref="JsonEditor.IsPathSegment"/> ile denetlemiştir.</summary>
    [Parameter]
    [EditorRequired]
    public string EnvironmentName { get; set; } = "";

    /// <summary>Proxy seçiminin kimlikleri (<c>GET /v1/proxies</c>'in sırasıyla).</summary>
    [Parameter]
    public IReadOnlyList<string> Proxies { get; set; } = [];

    /// <summary>
    /// Sayfanın aynı istekte başlattığı oturum (<c>PUT …/tracing</c> yanıtı). Verilirse panel onu gösterir: panelin
    /// okuması sayfanın işleyicisinden önce yapılmıştır.
    /// </summary>
    [Parameter]
    public TracingStatus? Started { get; set; }

    /// <summary>Statik SSR'da isteğin bağlamı.</summary>
    [CascadingParameter]
    public HttpContext? HttpContext { get; set; }

    [Inject]
    private ManagementApiClient Api { get; set; } = default!;

    [Inject]
    private NavigationManager Navigation { get; set; } = default!;

    [Inject]
    private ConsoleSession Session { get; set; } = default!;

    [SupplyParameterFromForm(Name = "proxy_id", FormName = StartForm)]
    private string? PostedProxy { get; set; }

    private TracingStatus? Status { get; set; }

    private ApiResponse? Failure { get; set; }

    private CancellationToken Aborted => HttpContext?.RequestAborted ?? CancellationToken.None;

    private string TracingPath => ApiPath.Format("/v1/environments/{0}/tracing", EnvironmentName);

    protected override Task OnInitializedAsync() => LoadAsync();

    protected override void OnParametersSet()
    {
        if (Started is not null)
        {
            Status = Started;
        }
    }

    private async Task LoadAsync()
    {
        var response = await Api.GetAsync(TracingPath, ManagementJsonContext.Client.TracingStatus, Aborted);
        if (response.Value is { } status)
        {
            Status = Started ?? status;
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

    private async Task StartAsync()
    {
        EnsureSession();
        var proxy = string.IsNullOrEmpty(PostedProxy) ? null : PostedProxy;
        var response = await Api.SendJsonAsync(ApiMethod.Put, TracingPath, new TracingRequest { ProxyId = proxy },
            ManagementJsonContext.Default.TracingRequest, null, Aborted);
        if (!response.IsSuccess)
        {
            Failure = response;
            return;
        }

        Status = JsonSerializer.Deserialize(response.Body, ManagementJsonContext.Client.TracingStatus)
            ?? throw new JsonException("The tracing response has no body.");
    }

    private async Task StopAsync()
    {
        EnsureSession();
        var response = await Api.SendAsync(ApiMethod.Delete, TracingPath, null, Aborted);
        if (!response.IsSuccess)
        {
            Failure = response;
            return;
        }

        await LoadAsync();
    }

    // ConsolePage'in olay kuralının paneldeki karşılığı (fail-closed): oturum yoksa (ör. bu render'ın okuması 401 aldı)
    // yazma yapılmaz. Oturumsuz yazma CP'de de 401 alırdı; denetim çağrının kendisini önler.
    private void EnsureSession()
    {
        if (Session.Current is null)
        {
            throw Session.Expire();
        }
    }

    private bool IsSelected(string id) => string.Equals(id, PostedProxy, StringComparison.Ordinal);
}
