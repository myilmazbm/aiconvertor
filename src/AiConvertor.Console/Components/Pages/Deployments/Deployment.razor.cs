using System.Globalization;
using System.Text.Json;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Common;
using AiConvertor.Api.Contracts.Deployments;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.Console.Api;
using AiConvertor.Console.Components.Shared;
using AiConvertor.Console.Text;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Components.Pages.Deployments;

/// <summary>
/// Ortamın dağıtımı (T-M8-10 Tasarım 1; FR-12.1, FR-12.4, FR-12.5): etkin revizyon, erişim adresi ve proxy satırları
/// (<c>GET …/deployment</c>) ile eylem formu (<c>POST …/deployments</c>). Eylemler deploy, undeploy, redeploy ve
/// rollback'tir; proxy seçimi <c>GET /v1/proxies</c>'tendir.
/// <list type="bullet">
/// <item>Gizli <c>expected_revision</c> sayfa yüklenirkenki etkin revizyondur (iyimser kilit; her istekte gönderilir).
/// Gizli <c>versions[&lt;proxy id&gt;]</c> her proxy'nin sayfa yüklenirkenki taslak sürümüdür (listenin <c>version</c>
/// alanı, ondalık tam sayı); deploy'da seçilen proxy'ninki <c>proxy_version</c> olarak gider. Böylece gözden geçirilen
/// taslak dağıtılır.</item>
/// <item>Uyarısız başarı (dry run değil): 302 <c>/console/environments/{ad}/revisions/{n}</c>. Dry run: doğrulama paneli
/// ve yeni snapshot'ın proxy listesi.</item>
/// <item>Uyarılı başarı (T-M10-09; K-040 (i)): 200 ve aynı sayfa. Yeni revizyon, sonuç bağlantısı ve uyarı paneli
/// görünür; tablo yeniden okunur ve gizli <c>expected_revision</c> yeni revizyondur. Aynı gövdenin ikinci gönderimi eski
/// revizyonu taşır ve 409 alır. Uyarı paneli dry run'da da görünür.</item>
/// <item>409 ERR-802: hata görünümü ve ortamın güncel revizyonu; gizli <c>expected_revision</c> güncel değere geçer.
/// 409 ERR-807: liste yeniden okunur; hata görünümü ve taslağın güncel sürümü görünür, seçilen proxy'nin gizli sürümü
/// güncel değere geçer. İkisinde de ikinci gönderim bilinçli kayıttır.</item>
/// <item>Öteki yanıt (ör. 422 ERR-801, 409 ERR-803, 404 ERR-603): hata görünümü; gönderilen değerler formda kalır.</item>
/// </list>
/// </summary>
/// <remarks>
/// Form sayfa okunurken de render edilir. Statik SSR gönderilen formu ilk render'dan sonra arar; oturumu düşmüş POST'ta
/// okuma 401 alır ve yanıt 400 değil, girişe yönlendirmedir (docs/konsol.md "Oturum"). Rollback bağlantısı formu
/// <c>?action=rollback&amp;target=&lt;n&gt;</c> sorgusuyla doldurur.
/// </remarks>
public partial class Deployment
{
    private const string DeploymentForm = "deployment";
    private const string Checked = "true";

    /// <summary>Ortamın adı (yol parametresi).</summary>
    [Parameter]
    public string EnvironmentName { get; set; } = "";

    [Inject]
    private NavigationManager Navigation { get; set; } = default!;

    [SupplyParameterFromQuery(Name = "action")]
    private string? QueryAction { get; set; }

    [SupplyParameterFromQuery(Name = "target")]
    private string? QueryTarget { get; set; }

    [SupplyParameterFromForm(Name = "action", FormName = DeploymentForm)]
    private string? PostedAction { get; set; }

    [SupplyParameterFromForm(Name = "proxy_id", FormName = DeploymentForm)]
    private string? PostedProxy { get; set; }

    [SupplyParameterFromForm(Name = "target_revision", FormName = DeploymentForm)]
    private string? PostedTarget { get; set; }

    [SupplyParameterFromForm(Name = "description", FormName = DeploymentForm)]
    private string? PostedDescription { get; set; }

    [SupplyParameterFromForm(Name = "keep", FormName = DeploymentForm)]
    private string? PostedKeep { get; set; }

    [SupplyParameterFromForm(Name = "dry_run", FormName = DeploymentForm)]
    private string? PostedDryRun { get; set; }

    [SupplyParameterFromForm(Name = "expected_revision", FormName = DeploymentForm)]
    private string? PostedExpected { get; set; }

    [SupplyParameterFromForm(Name = "versions", FormName = DeploymentForm)]
    private Dictionary<string, string>? PostedVersions { get; set; }

    private bool Valid { get; set; }

    private EnvironmentDeployment? Current { get; set; }

    private ApiResponse? LoadFailure { get; set; }

    private ApiResponse? Failure { get; set; }

    private string? Message { get; set; }

    private long? RevisionChanged { get; set; }

    private (string ProxyId, string Version)? DraftChanged { get; set; }

    private DeploymentResult? Validated { get; set; }

    /// <summary>Uyarılı başarılı dağıtımın revizyonu; uyarısız başarı sonuç sayfasına yönlendirir.</summary>
    private long? DeployedRevision { get; set; }

    private IReadOnlyList<DeploymentWarning> Warnings { get; set; } = [];

    /// <summary>Uyarıların kesilmemiş toplamı; <see cref="Warnings"/> sunucuda kesilmiş olabilir.</summary>
    private int WarningTotal { get; set; }

    // Formun değerleri: GET'te sayfanın okuduğu ve sorgunun verdiği, gönderimde formdan gelen değerler.
    private string Action { get; set; } = DeploymentActions.Deploy;

    private string ProxyId { get; set; } = "";

    private string TargetRevision { get; set; } = "";

    private string Description { get; set; } = "";

    private bool Keep { get; set; }

    private bool DryRun { get; set; }

    private string ExpectedRevision { get; set; } = "";

    /// <summary>Proxy kimliği → gizli taslak sürümü; seçim listesinin sırası <c>GET /v1/proxies</c>'in sırasıdır.</summary>
    private Dictionary<string, string> Versions { get; set; } = new(StringComparer.Ordinal);

    private string DeploymentPath => ApiPath.Format("/v1/environments/{0}/deployment", EnvironmentName);

    /// <summary>Gizli sürüm alanının adı: <c>versions[&lt;proxy id&gt;]</c> (sözlük bağlaması).</summary>
    internal static string VersionField(string proxyId) => "versions[" + proxyId + "]";

    /// <summary>Eylemin katalog etiketi; bilinmeyen eylem veri olarak ham gösterilir.</summary>
    internal static string ActionLabel(ConsoleText text, string action) => action switch
    {
        DeploymentActions.Deploy => text["deployment.action.deploy"],
        DeploymentActions.Undeploy => text["deployment.action.undeploy"],
        DeploymentActions.Redeploy => text["deployment.action.redeploy"],
        DeploymentActions.Rollback => text["deployment.action.rollback"],
        _ => action,
    };

    /// <summary>
    /// Uyarının metni koddan seçilir; bilinmeyen kodda sunucunun İngilizce iletisi veri olarak gösterilir (K-004).
    /// </summary>
    internal static string WarningText(ConsoleText text, DeploymentWarning warning) => warning.Code switch
    {
        DeploymentWarningCodes.RouteConflict => text["deployment.warning.route_conflict"],
        _ => warning.Message,
    };

    protected override async Task OnInitializedAsync()
    {
        Valid = JsonEditor.IsPathSegment(EnvironmentName);
        if (!Valid)
        {
            Navigation.NotFound();
            return;
        }

        if (QueryAction is { } action && DeploymentActions.All.Contains(action, StringComparer.Ordinal))
        {
            Action = action;
        }

        TargetRevision = QueryTarget ?? "";
        if (await LoadDeploymentAsync())
        {
            await LoadProxiesAsync();
        }
    }

    private async Task SubmitAsync()
    {
        Action = PostedAction ?? "";
        ProxyId = PostedProxy ?? "";
        TargetRevision = PostedTarget ?? "";
        Description = PostedDescription ?? "";
        Keep = string.Equals(PostedKeep, Checked, StringComparison.Ordinal);
        DryRun = string.Equals(PostedDryRun, Checked, StringComparison.Ordinal);
        ExpectedRevision = PostedExpected ?? "";
        // Gönderilen sürümler formda kalır: başarısız gönderimden sonraki gönderim de görülen taslakla kilitlenir.
        foreach (var (id, version) in PostedVersions ?? [])
        {
            if (Versions.ContainsKey(id))
            {
                Versions[id] = version;
            }
        }

        if (Request() is not { } request)
        {
            Message = T["deployment.invalid"];
            return;
        }

        var response = await Api.SendJsonAsync(ApiMethod.Post,
            ApiPath.Format("/v1/environments/{0}/deployments", EnvironmentName), request,
            ManagementJsonContext.Default.DeploymentRequest, null, Aborted);
        if (response.Status == StatusCodes.Status200OK)
        {
            var result = JsonSerializer.Deserialize(response.Body, ManagementJsonContext.Client.DeploymentResult)
                ?? throw new JsonException("The deployment response has no body.");
            Warnings = result.Warnings ?? [];
            WarningTotal = result.WarningCount ?? Warnings.Count;
            if (result.DryRun || result.Revision is not { } revision)
            {
                Validated = result;
            }
            else if (Warnings.Count == 0)
            {
                throw new NavigationException(ResultsLink(revision));
            }
            else
            {
                await ShowDeployedAsync(revision);
            }

            return;
        }

        Failure = response;
        var code = response.Problem?.Code;
        if (string.Equals(code, ManagementErrors.RevisionConflict.Code, StringComparison.Ordinal))
        {
            // Tablo ve gizli revizyon güncel dağıtıma geçer (LoadDeploymentAsync).
            if (await LoadDeploymentAsync())
            {
                RevisionChanged = Current!.Revision;
            }
        }
        else if (string.Equals(code, ManagementErrors.ProxyVersionConflict.Code, StringComparison.Ordinal)
            && request.ProxyId is { } proxyId)
        {
            await ShowDraftVersionAsync(proxyId);
        }
    }

    // Tablo yeni dağıtımdan okunur; okunamazsa eski revizyonun tablosu yeni revizyonun yanında kalmaz. Kilit okunan
    // değil, bu dağıtımın revizyonudur: araya giren dağıtım sonraki gönderimde 409 verir.
    private async Task ShowDeployedAsync(long revision)
    {
        DeployedRevision = revision;
        Current = null;
        await LoadDeploymentAsync();
        ExpectedRevision = ConsoleFormat.Number(revision);
    }

    // Taslağın güncel sürümü listenin version alanındadır; seçilen proxy'nin gizli ve görünen sürümü ona geçer. Liste
    // okunamazsa ya da proxy artık listede yoksa form gönderildiği gibi kalır.
    private async Task ShowDraftVersionAsync(string proxyId)
    {
        var response = await Api.GetAsync("/v1/proxies", ManagementJsonContext.Client.ResourceListProxySummary, Aborted);
        if (response.Value?.Items.FirstOrDefault(proxy => string.Equals(proxy.Id, proxyId, StringComparison.Ordinal))
            is not { } current)
        {
            return;
        }

        var version = ConsoleFormat.Number(current.Version);
        Versions[proxyId] = version;
        DraftChanged = (proxyId, version);
    }

    // Formdan istek: proxy yalnız deploy ve undeploy'da, hedef revizyon yalnız rollback'te gider (öteki eylemlerde API
    // 422 verirdi). Sayı ya da sürüm okunamazsa istek kurulmaz (fail-closed): /v1 çağrılmaz.
    private DeploymentRequest? Request()
    {
        var proxyId = Action is DeploymentActions.Deploy or DeploymentActions.Undeploy && ProxyId.Length > 0
            ? ProxyId
            : null;
        if (!TryNumber(ExpectedRevision, out var expected)
            || !TryNumber(Action == DeploymentActions.Rollback ? TargetRevision : "", out var target))
        {
            return null;
        }

        long? proxyVersion = null;
        if (Action == DeploymentActions.Deploy && proxyId is not null)
        {
            // Gizli sürüm listenin version'ıdır: ondalık, işaretsiz tam sayı. Boş, tırnaklı ya da başka biçimli değer
            // dağıtılacak taslağı belirlemez.
            if (PostedVersions is null || !PostedVersions.TryGetValue(proxyId, out var posted)
                || !long.TryParse(posted, NumberStyles.None, CultureInfo.InvariantCulture, out var version))
            {
                return null;
            }

            proxyVersion = version;
        }

        return new DeploymentRequest
        {
            Action = Action,
            ProxyId = proxyId,
            ProxyVersion = proxyVersion,
            TargetRevision = target,
            ExpectedRevision = expected,
            Description = Description.Length > 0 ? Description : null,
            Keep = Keep,
            DryRun = DryRun,
        };
    }

    private async Task<bool> LoadDeploymentAsync()
    {
        var response = await Api.GetAsync(DeploymentPath, ManagementJsonContext.Client.EnvironmentDeployment, Aborted);
        if (response.Value is { } deployment)
        {
            Current = deployment;
            ExpectedRevision = ConsoleFormat.Number(deployment.Revision);
            return true;
        }

        if (response.Status == StatusCodes.Status404NotFound)
        {
            Navigation.NotFound();
        }
        else
        {
            LoadFailure = response;
        }

        return false;
    }

    // Gizli sürümler listenin version değerleridir; gönderimde formdan gelenler bunların üzerine yazılır.
    private async Task LoadProxiesAsync()
    {
        var response = await Api.GetAsync("/v1/proxies", ManagementJsonContext.Client.ResourceListProxySummary, Aborted);
        if (response.Value is not { } list)
        {
            LoadFailure = response;
            return;
        }

        var versions = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var proxy in list.Items)
        {
            versions[proxy.Id] = ConsoleFormat.Number(proxy.Version);
        }

        Versions = versions;
    }

    private string ResultsLink(long revision) =>
        ApiPath.Format("/console/environments/{0}/revisions/{1}", EnvironmentName, ConsoleFormat.Number(revision));

    private bool IsAction(string action) => string.Equals(Action, action, StringComparison.Ordinal);

    private bool IsProxy(string id) => string.Equals(ProxyId, id, StringComparison.Ordinal);

    // Boş alan gönderilmez (null); öteki değer ondalık, işaretsiz tam sayı olmalıdır.
    private static bool TryNumber(string value, out long? number)
    {
        number = null;
        if (value.Length == 0)
        {
            return true;
        }

        if (!long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed))
        {
            return false;
        }

        number = parsed;
        return true;
    }
}
