using AiConvertor.Console.Api;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Components.Shared;

/// <summary><see cref="JsonEditor"/>'ın modu.</summary>
public enum JsonEditorMode
{
    /// <summary>Metin kaynak yoluna <c>POST</c> ile gönderilir; <c>If-Match</c> yoktur.</summary>
    Create,

    /// <summary>Metin kaynak yoluna <c>PUT</c> ile, gizli alandaki ETag <c>If-Match</c>'te gönderilir.</summary>
    Update,
}

/// <summary>
/// Snapshot biçimli bir gövdenin JSON metin düzenleyicisi (T-M8-08 Tasarım 1; K-037 (g)). Metin olduğu gibi gönderilir;
/// doğrulama sunucudadır. Form alanları <c>text</c> ve gizli <c>etag</c>'dir.
/// <list type="bullet">
/// <item>200 ve 201: düzenleyici sunucunun kanonik metnini ve yeni ETag'i gösterir. <see cref="CreatedTarget"/>
/// verilmişse 201 oluşan kaynağın konsol sayfasına yönlendirir (T-M8-09 KK-2).</item>
/// <item>412: kaynak yeniden okunur. Çakışma paneli sunucunun güncel metnini salt okunur gösterir; kullanıcının metni
/// düzenleyicide kalır ve gizli ETag güncel değere geçer. İkinci kayıt bilinçli üzerine yazmadır (FR-20.6).</item>
/// <item>Öteki yanıt (ör. 400, 422): <see cref="ProblemView"/>; metin ve gönderilen ETag korunur.</item>
/// <item>Silme (yalnız <see cref="JsonEditorMode.Update"/> modunda ve <see cref="DeleteTarget"/> verilince): onay kutusu
/// işaretsizse <c>/v1</c> çağrılmaz. <c>DELETE</c> gizli ETag'i <c>If-Match</c>'te taşır; 2xx yanıt
/// <see cref="DeleteTarget"/>'a yönlendirir.</item>
/// </list>
/// </summary>
/// <remarks>
/// Sayfa her istekte kaynağı yeniden okur ve güncel metni ile ETag'i parametre olarak verir. Gönderimden sonra
/// düzenleyici bu parametreleri değil, formdan gelen metni ve ETag'i kullanır. Aksi halde başarısız bir kaydın (ör. 422)
/// ardından gelen kayıt, arada başkasının yaptığı değişikliğin üzerine sessizce yazardı.
/// </remarks>
public partial class JsonEditor
{
    private const string SaveForm = "json-editor";
    private const string DeleteForm = "json-editor-delete";
    private const string Confirmed = "true";

    /// <summary>Kaynağın <c>/v1</c> yolu: <see cref="JsonEditorMode.Create"/>'te koleksiyon, aksi halde kaynağın kendisi.</summary>
    [Parameter]
    [EditorRequired]
    public string Path { get; set; } = "";

    /// <summary>Düzenleyicinin başlığı (katalog metni).</summary>
    [Parameter]
    [EditorRequired]
    public string Title { get; set; } = "";

    /// <summary>Oluşturma ya da güncelleme.</summary>
    [Parameter]
    [EditorRequired]
    public JsonEditorMode Mode { get; set; }

    /// <summary>Düzenleyicinin ilk metni (güncellemede kaynağın kanonik metni).</summary>
    [Parameter]
    public string InitialText { get; set; } = "";

    /// <summary>Güncellemede kaynağın ETag'i (ör. <c>"3"</c>).</summary>
    [Parameter]
    public string? ETag { get; set; }

    /// <summary>Silmeden sonra gidilen konsol yolu; null ise silme formu yoktur.</summary>
    [Parameter]
    public string? DeleteTarget { get; set; }

    /// <summary>
    /// <see cref="JsonEditorMode.Create"/>'te 201'den sonra gidilen konsol yolunun şablonu (ör.
    /// <c>/console/proxies/{0}</c>); <c>{0}</c> yanıtın <c>Location</c> başlığının son yol parçasıdır (oluşan kaynağın
    /// kimliği). Null ise ya da başlıktan kimlik okunamazsa düzenleyici kanonik metni gösterir.
    /// </summary>
    [Parameter]
    public string? CreatedTarget { get; set; }

    /// <summary>Statik SSR'da isteğin bağlamı.</summary>
    [CascadingParameter]
    public HttpContext? HttpContext { get; set; }

    [Inject]
    private ManagementApiClient Api { get; set; } = default!;

    [SupplyParameterFromForm(Name = "text", FormName = SaveForm)]
    private string? PostedText { get; set; }

    [SupplyParameterFromForm(Name = "etag", FormName = SaveForm)]
    private string? PostedETag { get; set; }

    [SupplyParameterFromForm(Name = "etag", FormName = DeleteForm)]
    private string? DeleteETag { get; set; }

    [SupplyParameterFromForm(Name = "confirm", FormName = DeleteForm)]
    private string? Confirm { get; set; }

    private string Text { get; set; } = "";

    private string? CurrentETag { get; set; }

    private string? Conflict { get; set; }

    private ApiResponse? Failure { get; set; }

    private string? Message { get; set; }

    private bool Submitted { get; set; }

    private CancellationToken Aborted => HttpContext?.RequestAborted ?? CancellationToken.None;

    /// <summary>
    /// <c>If-Match</c>'e yazılacak değer: güçlü ETag biçimindeyse (<c>"…"</c>; içinde tırnak, ters bölü, boşluk ve denetim
    /// karakteri yok) kendisi, değilse null. Gizli alan sunucunun ETag'idir; elle bozulmuş değer gönderilmez ve sunucu var
    /// olan kaynağa koşulsuz yazmayı 428 ile reddeder. İstemci geçersiz <c>If-Match</c>'i istisnayla reddettiği için bu
    /// denetim olmadan bozuk alan 500 sayfası verirdi.
    /// </summary>
    internal static string? IfMatch(string? etag)
    {
        if (etag is null || etag.Length < 2 || etag[0] != '"' || etag[^1] != '"')
        {
            return null;
        }

        foreach (var c in etag.AsSpan(1, etag.Length - 2))
        {
            if (c is < '!' or > '~' or '"' or '\\')
            {
                return null;
            }
        }

        return etag;
    }

    /// <summary>
    /// Bir yol parçasının en çok karakter sayısı (T-M8-DZ-11 Tasarım 6). Sunucudaki her ad ve kimlik en çok 64
    /// karakterdir (<c>ConfigNames.MaxIdentifierLength</c>); daha uzun parça kesin reddedilir. Kaçışlı parça en çok
    /// 9 216 karakterdir.
    /// </summary>
    internal const int MaxPathSegmentLength = 1_024;

    /// <summary>
    /// Ad bir <c>/v1</c> yolunda tek parça olarak gönderilebilir: 1–<see cref="MaxPathSegmentLength"/> karakter,
    /// <c>.</c> değil ve <c>..</c> içermez. Uzunluk önce denetlenir: form değeri kaçışla 9 katına büyür ve sınırsız parça
    /// yolu kurarken boyuyla orantılı bellek ayırtırdı. İstemcinin yol koruması (<see cref="ManagementApiClient"/>) nokta
    /// parçalarını reddeder; sayfalar böyle bir ortam adında 404, değişken adında konsol mesajı verir.
    /// </summary>
    internal static bool IsPathSegment(string? value) =>
        value is { Length: > 0 and <= MaxPathSegmentLength } && value != "."
        && !value.Contains("..", StringComparison.Ordinal);

    /// <summary>
    /// <c>Location</c> başlığının son yol parçası, kaçışı çözülmüş (ör. <c>/v1/proxies/p1</c> → <c>p1</c>); başlık yoksa
    /// ya da parça <see cref="IsPathSegment"/> değilse null.
    /// </summary>
    internal static string? CreatedId(string? location)
    {
        var id = location is null ? null : Uri.UnescapeDataString(location[(location.LastIndexOf('/') + 1)..]);
        return IsPathSegment(id) ? id : null;
    }

    protected override void OnParametersSet()
    {
        if (!Submitted)
        {
            Text = InitialText;
            CurrentETag = ETag;
        }
    }

    private async Task SaveAsync()
    {
        Submitted = true;
        Text = PostedText ?? "";
        CurrentETag = PostedETag;
        var response = Mode == JsonEditorMode.Create
            ? await Api.SendJsonTextAsync(ApiMethod.Post, Path, Text, null, Aborted)
            : await Api.SendJsonTextAsync(ApiMethod.Put, Path, Text, IfMatch(PostedETag), Aborted);
        switch (response.Status)
        {
            case StatusCodes.Status201Created when CreatedTarget is not null && CreatedId(response.Location) is { } id:
                throw new NavigationException(ApiPath.Format(CreatedTarget, id));
            case StatusCodes.Status200OK or StatusCodes.Status201Created:
                Text = response.Body;
                CurrentETag = response.ETag;
                Message = T["editor.saved"];
                break;
            case StatusCodes.Status412PreconditionFailed:
                var current = await Api.SendAsync(ApiMethod.Get, Path, null, Aborted);
                if (current.IsSuccess)
                {
                    Conflict = current.Body;
                    CurrentETag = current.ETag;
                }
                else
                {
                    Failure = current;
                }

                break;
            default:
                Failure = response;
                break;
        }
    }

    // Başarısız silmede düzenleyici sayfanın bu istekte okuduğu güncel metni ve ETag'i gösterir; ikisi birbirine uyar.
    private async Task DeleteAsync()
    {
        if (!string.Equals(Confirm, Confirmed, StringComparison.Ordinal))
        {
            Message = T["common.delete_unconfirmed"];
            return;
        }

        var response = await Api.SendAsync(ApiMethod.Delete, Path, IfMatch(DeleteETag), Aborted);
        // Silme formu yalnız DeleteTarget verilince render edilir; çerçeve render edilmemiş forma gönderimi 400 ile reddeder.
        if (response.IsSuccess)
        {
            throw new NavigationException(DeleteTarget ?? "/console");
        }

        Failure = response;
    }
}
