using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Proxies;
using AiConvertor.Console.Api;
using AiConvertor.Console.Text;

namespace AiConvertor.Console.Components.Pages.Proxies;

/// <summary>
/// Proxy listesi (T-M8-09 Tasarım 1; FR-1.1, FR-1.2): <c>GET /v1/proxies</c>'in sırasıyla (kimliğe göre ordinal) kimlik,
/// ad, tip, taban yolu ve dağıtımlar (<c>ortam@revizyon</c>, ortam adı sırasıyla). Kimlik proxy'nin sayfasına
/// bağlanır. "Yeni proxy" ve "içe aktarma" bağlantıları her zaman görünür. Proxy yoksa boş durum metni, liste okunamazsa
/// hata görünümü gösterilir.
/// </summary>
public partial class ProxyList
{
    private IReadOnlyList<ProxySummary>? Proxies { get; set; }

    private ApiResponse? Failure { get; set; }

    protected override async Task OnInitializedAsync()
    {
        var response = await Api.GetAsync("/v1/proxies", ManagementJsonContext.Client.ResourceListProxySummary, Aborted);
        if (response.Value is { } list)
        {
            Proxies = list.Items;
        }
        else
        {
            Failure = response;
        }
    }

    private static string Link(string id) => ApiPath.Format("/console/proxies/{0}", id);

    private static string Deployments(ProxySummary proxy) =>
        string.Join(", ", proxy.Deployments.Select(d => d.Environment + "@" + ConsoleFormat.Number(d.Revision)));
}
