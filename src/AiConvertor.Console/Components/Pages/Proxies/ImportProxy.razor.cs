using System.Text;
using System.Text.Unicode;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Common;
using AiConvertor.Api.Contracts.Proxies;
using AiConvertor.Console.Api;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Components.Pages.Proxies;

/// <summary>
/// OpenAPI/Swagger içe aktarma formu (T-M8-09 Tasarım 3; FR-1.2), <c>multipart/form-data</c>: proxy kimliği, ad, taban
/// yolu, hedefler (satır başına bir URL; boş satırlar atlanır; en çok 65 öğe okunur, <see cref="TargetList"/>) ve
/// kaynak. Kaynak <c>url</c> alanı, <c>content</c> metin alanı ya da <c>file</c> dosya alanıdır. Boş ad, taban yolu ve
/// hedef listesi gönderilmez; sunucu belgeden türetir.
/// <list type="bullet">
/// <item>Kaynaklardan tam biri dolu değilse <c>import.source_required</c>; dosya UTF-8 değilse <c>import.not_utf8</c>;
/// içerik ya da dosya 5 242 880 bayttan (UTF-8) büyükse <c>import.too_large</c>. Üç durumda da <c>/v1</c>
/// çağrılmaz.</item>
/// <item>İstek <c>POST /v1/proxies/import</c>'tur; gövde <see cref="BodyLimit"/> ile yazılır (aşımda yerel 413, istek
/// gönderilmez). 201 → 302 <c>/console/proxies/{id}</c>. Öteki yanıt hata görünümüdür (ERR-804 satırları <c>#/…</c>
/// işaretçisiyle, ERR-805, ERR-806, yerel 413); girilen değerler formda kalır, dosya kalmaz.</item>
/// </list>
/// </summary>
public partial class ImportProxy
{
    /// <summary>
    /// İçe aktarma isteğinin gövde sınırı (T-M8-DZ-11 Tasarım 5): <see cref="RequestBodyLimit.Import"/>. İçeriğin ve
    /// dosyanın UTF-8 bayt sınırı <see cref="ManagementRequestLimits.ImportContentBytes"/>'tır (docs/yonetim-api.md
    /// "İçe aktarma isteği").
    /// </summary>
    internal static RequestBodyLimit BodyLimit => RequestBodyLimit.Import;

    private const string FormName = "proxy-import";
    private const string FileField = "file";

    [SupplyParameterFromForm(Name = "proxy_id", FormName = FormName)]
    private string? ProxyId { get; set; }

    [SupplyParameterFromForm(Name = "name", FormName = FormName)]
    private string? Name { get; set; }

    [SupplyParameterFromForm(Name = "base_path", FormName = FormName)]
    private string? BasePath { get; set; }

    [SupplyParameterFromForm(Name = "targets", FormName = FormName)]
    private string? Targets { get; set; }

    [SupplyParameterFromForm(Name = "url", FormName = FormName)]
    private string? Url { get; set; }

    [SupplyParameterFromForm(Name = "content", FormName = FormName)]
    private string? Content { get; set; }

    private string? Message { get; set; }

    private ApiResponse? Failure { get; set; }

    /// <summary>
    /// Hedef metin alanının URL'leri: metin baştan sona satır satır okunur (<c>\n</c>); satırlar kırpılır
    /// (<see cref="char.IsWhiteSpace(char)"/>), boş satırlar atlanır. Metin bölünmez; en çok
    /// <see cref="ManagementRequestLimits.ImportTargets"/> + 1 öğe okunur ve okuma orada durur (T-M8-DZ-06). Fazla öğe
    /// isteğe girer: sınırı sunucu uygular (<c>targets</c> 1–64 öğe, aşımda 422 <c>out_of_range</c>,
    /// <c>$.targets</c>) ve konsol onun 422 yanıtını gösterir.
    /// </summary>
    /// <returns>En çok <see cref="ManagementRequestLimits.ImportTargets"/> + 1 URL; hiç URL yoksa null.</returns>
    internal static IReadOnlyList<string>? TargetList(string? text)
    {
        var targets = new List<string>();
        var rest = (text ?? "").AsSpan();
        while (targets.Count <= ManagementRequestLimits.ImportTargets)
        {
            var end = rest.IndexOf('\n');
            var line = (end < 0 ? rest : rest[..end]).Trim();
            if (!line.IsEmpty)
            {
                targets.Add(line.ToString());
            }

            if (end < 0)
            {
                break;
            }

            rest = rest[(end + 1)..];
        }

        return targets.Count == 0 ? null : targets;
    }

    private async Task ImportAsync()
    {
        var context = HttpContext ?? throw new InvalidOperationException("The console renders only with static SSR.");
        var form = await context.Request.ReadFormAsync(Aborted);
        var file = form.Files.GetFile(FileField) is { Length: > 0 } posted ? posted : null;
        var hasUrl = !string.IsNullOrEmpty(Url);
        var hasContent = !string.IsNullOrEmpty(Content);
        if ((hasUrl ? 1 : 0) + (hasContent ? 1 : 0) + (file is null ? 0 : 1) != 1)
        {
            Message = T["import.source_required"];
            return;
        }

        var content = hasContent ? Content : null;
        if (file is not null)
        {
            content = await ReadAsync(file);
            if (content is null)
            {
                return;
            }
        }
        else if (content is not null && Encoding.UTF8.GetByteCount(content) > ManagementRequestLimits.ImportContentBytes)
        {
            Message = T["import.too_large"];
            return;
        }

        var request = new ProxyImportRequest
        {
            ProxyId = ProxyId ?? "",
            Name = string.IsNullOrEmpty(Name) ? null : Name,
            BasePath = string.IsNullOrEmpty(BasePath) ? null : BasePath,
            Targets = TargetList(Targets),
            Source = new ImportSource { Url = hasUrl ? Url : null, Content = content },
        };
        var response = await Api.SendJsonAsync(ApiMethod.Post, "/v1/proxies/import", request,
            ManagementJsonContext.Default.ProxyImportRequest, null, BodyLimit, Aborted);
        if (response.Status == StatusCodes.Status201Created)
        {
            throw new NavigationException(ApiPath.Format("/console/proxies/{0}", request.ProxyId));
        }

        Failure = response;
    }

    // Boyut okumadan önce denetlenir; dosya katı UTF-8 olarak çözülür (BOM korunur, sunucu onu tanır).
    private async Task<string?> ReadAsync(IFormFile file)
    {
        if (file.Length > ManagementRequestLimits.ImportContentBytes)
        {
            Message = T["import.too_large"];
            return null;
        }

        var bytes = new byte[file.Length];
        await using (var stream = file.OpenReadStream())
        {
            await stream.ReadExactlyAsync(bytes, Aborted);
        }

        if (!Utf8.IsValid(bytes))
        {
            Message = T["import.not_utf8"];
            return null;
        }

        return Encoding.UTF8.GetString(bytes);
    }
}
