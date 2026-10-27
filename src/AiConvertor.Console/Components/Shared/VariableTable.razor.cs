using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Variables;
using AiConvertor.Console.Api;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Components.Shared;

/// <summary>
/// Bir kapsamın değişkenleri (T-M8-08 Tasarım 5; FR-17.2): tablo, yazma formu ve silme formu. Global sayfa ve ortam
/// sayfası aynı bileşeni kullanır; fark yalnız <see cref="Collection"/>'dır.
/// <list type="bullet">
/// <item>Tablo ad, secret ve değeri gösterir; secret değişkenin değeri <c>***</c>'dır. Satırın bağlantısı
/// (<c>?edit=&lt;ad&gt;</c>) yazma formunu o değişkenle doldurur: ad, değer (secret değilse), gizli <c>etag</c>
/// (listedeki ETag; değişken yoksa boş) ve ETag'in ait olduğu ad (gizli <c>etag_for</c>).</item>
/// <item>Yazma <c>PUT …/{ad}</c> upsert'üdür; <c>If-Match</c> yalnız ETag varsa ve gönderilen ad <c>etag_for</c>'a
/// eşitse gider. 412'de liste yeniden okunur; uyarı satırın güncel değerini (secret ise <c>***</c>) ve yeni ETag'i
/// gösterir, gizli ETag güncel değere geçer ve kullanıcının değeri formda kalır. İkinci yazım bilinçli üzerine yazmadır
/// (FR-20.6).</item>
/// <item>Silme formu formdaki ad listede varsa ve silme gönderiminin yanıtında görünür; onay kutusu işaretsizse
/// <c>/v1</c> çağrılmaz. <c>DELETE</c> gizli ETag'i <c>If-Match</c>'te taşır; 2xx yanıt sorgusuz sayfaya
/// yönlendirir.</item>
/// <item>Secret değer hiçbir yanıtta forma ve sayfaya geri yazılmaz.</item>
/// <item>Liste 404 ise (ortam yok) sayfa 404'tür.</item>
/// </list>
/// </summary>
public partial class VariableTable
{
    private const string WriteForm = "variable-write";
    private const string DeleteForm = "variable-delete";
    private const string Checked = "true";
    private const string Mask = "***";

    /// <summary>Kapsamın <c>/v1</c> koleksiyon yolu (kaçışlı), ör. <c>/v1/variables</c>.</summary>
    [Parameter]
    [EditorRequired]
    public string Collection { get; set; } = "";

    /// <summary>Statik SSR'da isteğin bağlamı.</summary>
    [CascadingParameter]
    public HttpContext? HttpContext { get; set; }

    [Inject]
    private ManagementApiClient Api { get; set; } = default!;

    [Inject]
    private NavigationManager Navigation { get; set; } = default!;

    [SupplyParameterFromQuery(Name = "edit")]
    private string? Edit { get; set; }

    [SupplyParameterFromForm(Name = "name", FormName = WriteForm)]
    private string? PostedName { get; set; }

    [SupplyParameterFromForm(Name = "value", FormName = WriteForm)]
    private string? PostedValue { get; set; }

    [SupplyParameterFromForm(Name = "secret", FormName = WriteForm)]
    private string? PostedSecret { get; set; }

    [SupplyParameterFromForm(Name = "etag", FormName = WriteForm)]
    private string? PostedETag { get; set; }

    [SupplyParameterFromForm(Name = "etag_for", FormName = WriteForm)]
    private string? PostedETagFor { get; set; }

    [SupplyParameterFromForm(Name = "name", FormName = DeleteForm)]
    private string? DeleteName { get; set; }

    [SupplyParameterFromForm(Name = "etag", FormName = DeleteForm)]
    private string? DeleteETag { get; set; }

    [SupplyParameterFromForm(Name = "confirm", FormName = DeleteForm)]
    private string? Confirm { get; set; }

    private IReadOnlyList<VariableResource>? Items { get; set; }

    private bool Conflicted { get; set; }

    private VariableResource? Current { get; set; }

    private ApiResponse? Failure { get; set; }

    private string? Message { get; set; }

    private string EditName { get; set; } = "";

    private string EditValue { get; set; } = "";

    private bool EditSecret { get; set; }

    private string EditETag { get; set; } = "";

    private CancellationToken Aborted => HttpContext?.RequestAborted ?? CancellationToken.None;

    // Silme gönderiminde form her zaman render edilir. Statik SSR gönderilen formu ilk render'dan sonra arar ve bulamazsa
    // isteği 400 ile reddeder. Sorgusuz sayfada (ör. yazmanın yanıtından) formdaki ad ilk render'da boştur; ad bu arada
    // başkasınca silinmişse listede yoktur. İkinci durumda DELETE'in 404'ü hata görünümüdür.
    private bool DeleteVisible => Find(EditName) is not null || DeleteName is not null;

    protected override async Task OnInitializedAsync()
    {
        if (await LoadAsync() && Edit is not null)
        {
            Select(Edit);
        }
    }

    private async Task WriteAsync()
    {
        var name = PostedName ?? "";
        var value = PostedValue ?? "";
        var secret = string.Equals(PostedSecret, Checked, StringComparison.Ordinal);
        // ETag yalnız ait olduğu ada gider. Ad alanı düzenlenebilir ve her yeni değişkenin ETag'i aynı değerle başlar;
        // başka adın ETag'i, kullanıcının görmediği değişkenin üzerine yazdırırdı (FR-20.6). Başlıksız yazım var olan
        // değişkende 428'dir.
        var etag = string.Equals(PostedETagFor, name, StringComparison.Ordinal) ? PostedETag ?? "" : "";
        (EditName, EditSecret, EditETag) = (name, secret, etag);
        EditValue = secret ? "" : value;
        if (!JsonEditor.IsPathSegment(name))
        {
            Message = T["variables.name_invalid"];
            return;
        }

        var response = await Api.SendJsonAsync(ApiMethod.Put, ItemPath(name),
            new VariableWrite { Value = value, Secret = secret }, ManagementJsonContext.Default.VariableWrite,
            JsonEditor.IfMatch(EditETag), Aborted);
        if (response.IsSuccess)
        {
            Message = T["variables.saved"];
            if (await LoadAsync())
            {
                Select(name);
            }
        }
        else if (response.Status == StatusCodes.Status412PreconditionFailed)
        {
            if (await LoadAsync())
            {
                Conflicted = true;
                Current = Find(name);
                EditETag = Current?.Etag ?? "";
            }
        }
        else
        {
            Failure = response;
        }
    }

    // Form, gönderilen değişkenin listedeki güncel durumunu gösterir: başarısız silmeden sonra yeniden onaylanan silme
    // görülen sürümle yapılır.
    private async Task DeleteAsync()
    {
        var name = DeleteName ?? "";
        Select(name);
        if (!string.Equals(Confirm, Checked, StringComparison.Ordinal))
        {
            Message = T["common.delete_unconfirmed"];
            return;
        }

        if (!JsonEditor.IsPathSegment(name))
        {
            Message = T["variables.name_invalid"];
            return;
        }

        var response = await Api.SendAsync(ApiMethod.Delete, ItemPath(name), JsonEditor.IfMatch(DeleteETag), Aborted);
        if (response.IsSuccess)
        {
            throw new NavigationException(new Uri(Navigation.Uri).AbsolutePath);
        }

        Failure = response;
    }

    private async Task<bool> LoadAsync()
    {
        var response = await Api.GetAsync(Collection, ManagementJsonContext.Client.ResourceListVariableResource, Aborted);
        if (response.Value is { } list)
        {
            Items = list.Items;
            return true;
        }

        if (response.Status == StatusCodes.Status404NotFound)
        {
            Navigation.NotFound();
        }
        else
        {
            Failure = response;
        }

        return false;
    }

    private void Select(string name)
    {
        var item = Find(name);
        EditName = name;
        EditSecret = item?.Secret ?? false;
        EditValue = item is { Secret: false, Value: { } value } ? value : "";
        EditETag = item?.Etag ?? "";
    }

    private VariableResource? Find(string name) =>
        Items?.FirstOrDefault(item => string.Equals(item.Name, name, StringComparison.Ordinal));

    private string ItemPath(string name) => Collection + "/" + Uri.EscapeDataString(name);

    private static string EditLink(string name) => "?edit=" + Uri.EscapeDataString(name);

    private static string Shown(VariableResource item) => item.Secret ? Mask : item.Value ?? "";
}
