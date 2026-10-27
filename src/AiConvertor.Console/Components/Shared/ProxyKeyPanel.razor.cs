using System.Text.Json;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Proxies;
using AiConvertor.Console.Api;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Components.Shared;

/// <summary>
/// Bir proxy'nin bir ortamdaki proxy key'i (T-M8-09 Tasarım 4; FR-1.4, K-034). Anahtar her istekte
/// <c>GET …/proxy-key</c> ile okunur; 404 "anahtar yok"tur.
/// <list type="bullet">
/// <item>"Üret": <c>POST …/proxy-key</c>. "Yenile": onay kutusu işaretliyse <c>POST …/proxy-key/rotate</c> ve gövde
/// <c>{"confirm":true}</c>; işaretsizse çağrı yapılmaz.</item>
/// <item>Yenileme formu render anındaki <c>client_id</c>'yi gizli alanda taşır. Gönderimde anahtar aynı istekte yeniden
/// okunmuştur; <c>client_id</c> farklıysa (ör. aynı form ikinci kez gönderildi) rotate çağrılmaz ve
/// <c>proxy_key.already_rotated</c> görünür.</item>
/// <item>Üretim ve yenilemenin secret'ı yalnız o yanıtın sayfasında bir kez gösterilir; çereze, oturuma ve forma
/// girmez. Yanıt yeniden dağıtım notunu taşır: anahtar revizyona yalnız dağıtımla girer.</item>
/// <item>Öteki yanıt (ör. 409 ERR-604) hata görünümüdür.</item>
/// </list>
/// </summary>
/// <remarks>
/// Statik SSR, POST'ta gönderilen formu sayfa render edildikten sonra arar ve bulamazsa yanıt 400'dür. Bu yüzden iki
/// form kendi gönderimlerinde de render edilir: anahtar varken gönderilen üretim ERR-604'e, anahtar yokken gönderilen
/// yenileme <c>proxy_key.already_rotated</c>'a, oturumu düşmüş gönderim girişe yönlendirmeye varır.
/// </remarks>
public partial class ProxyKeyPanel
{
    private const string CreateForm = "proxy-key-create";
    private const string RotateForm = "proxy-key-rotate";
    private const string Checked = "true";

    /// <summary>Proxy'nin kimliği (kaçışsız); sayfa onu <see cref="JsonEditor.IsPathSegment"/> ile denetlemiştir.</summary>
    [Parameter]
    [EditorRequired]
    public string ProxyId { get; set; } = "";

    /// <summary>Ortamın adı (kaçışsız); sayfa onu <see cref="JsonEditor.IsPathSegment"/> ile denetlemiştir.</summary>
    [Parameter]
    [EditorRequired]
    public string Environment { get; set; } = "";

    /// <summary>Statik SSR'da isteğin bağlamı.</summary>
    [CascadingParameter]
    public HttpContext? HttpContext { get; set; }

    [Inject]
    private ManagementApiClient Api { get; set; } = default!;

    [SupplyParameterFromForm(Name = "environment", FormName = CreateForm)]
    private string? PostedCreate { get; set; }

    [SupplyParameterFromForm(Name = "client_id", FormName = RotateForm)]
    private string? PostedClientId { get; set; }

    [SupplyParameterFromForm(Name = "confirm", FormName = RotateForm)]
    private string? Confirm { get; set; }

    private bool Handled { get; set; }

    private bool Missing { get; set; }

    private ProxyKeyResource? Key { get; set; }

    private string? Secret { get; set; }

    private ApiResponse? Failure { get; set; }

    private string? Message { get; set; }

    private CancellationToken Aborted => HttpContext?.RequestAborted ?? CancellationToken.None;

    private string KeyPath => ApiPath.Format("/v1/environments/{0}/proxies/{1}/proxy-key", Environment, ProxyId);

    private string RotatePath =>
        ApiPath.Format("/v1/environments/{0}/proxies/{1}/proxy-key/rotate", Environment, ProxyId);

    private bool CreateVisible => Key is null || (PostedCreate is not null && !Handled);

    private bool RotateVisible => Key is not null || (PostedClientId is not null && !Handled);

    protected override async Task OnInitializedAsync()
    {
        var response = await Api.GetAsync(KeyPath, ManagementJsonContext.Client.ProxyKeyResource, Aborted);
        if (response.Value is { } key)
        {
            Key = key;
        }
        else if (response.Status == StatusCodes.Status404NotFound)
        {
            Missing = true;
        }
        else
        {
            Failure = response;
        }
    }

    private async Task CreateAsync()
    {
        Handled = true;
        Show(await Api.SendAsync(ApiMethod.Post, KeyPath, null, Aborted), StatusCodes.Status201Created);
    }

    private async Task RotateAsync()
    {
        Handled = true;
        if (!string.Equals(Confirm, Checked, StringComparison.Ordinal))
        {
            Message = T["proxy_key.rotate_unconfirmed"];
            return;
        }

        // Anahtar formun render'ından sonra değiştiyse yenileme kullanıcının görmediği anahtarı geçersiz kılardı.
        if (Key is null || !string.Equals(Key.ClientId, PostedClientId, StringComparison.Ordinal))
        {
            Message = T["proxy_key.already_rotated"];
            return;
        }

        Show(await Api.SendJsonAsync(ApiMethod.Post, RotatePath, new ProxyKeyRotateRequest { Confirm = true },
            ManagementJsonContext.Default.ProxyKeyRotateRequest, null, Aborted), StatusCodes.Status200OK);
    }

    private void Show(ApiResponse response, int success)
    {
        if (response.Status != success)
        {
            Failure = response;
            return;
        }

        var created = JsonSerializer.Deserialize(response.Body, ManagementJsonContext.Client.ProxyKeyCreated)
            ?? throw new JsonException("The proxy key response has no body.");
        Key = new ProxyKeyResource
        {
            ClientId = created.ClientId,
            CreatedAt = created.CreatedAt,
            RotatedAt = created.RotatedAt,
        };
        Secret = created.ClientSecret;
        Missing = false;
    }
}
