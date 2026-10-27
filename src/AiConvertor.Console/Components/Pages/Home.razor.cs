using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Environments;
using AiConvertor.Console.Api;

namespace AiConvertor.Console.Components.Pages;

/// <summary>
/// Ortam listesi, konsolun ana sayfası (T-M8-08 Tasarım 2; FR-20, FR-12.1): <c>GET /v1/environments</c>'in sırasıyla
/// (ada göre ordinal) ad, tip, protokol ailesi, etkin revizyon ve şablon varsa erişim adresi. Ad ortamın sayfasına
/// bağlanır; tip ve protokol ailesi API'nin dize değerleridir. Ortam yoksa boş durum metni görünür. "Yeni ortam"
/// bağlantısı her zaman görünür (MVP'de oturum admin'dir). Liste okunamazsa hata görünümü gösterilir.
/// </summary>
public partial class Home
{
    private IReadOnlyList<EnvironmentSummary>? Environments { get; set; }

    private ApiResponse? Failure { get; set; }

    protected override async Task OnInitializedAsync()
    {
        var response = await Api.GetAsync("/v1/environments",
            ManagementJsonContext.Client.ResourceListEnvironmentSummary, Aborted);
        if (response.Value is { } list)
        {
            Environments = list.Items;
        }
        else
        {
            Failure = response;
        }
    }

    private static string Link(string name) => ApiPath.Format("/console/environments/{0}", name);
}
