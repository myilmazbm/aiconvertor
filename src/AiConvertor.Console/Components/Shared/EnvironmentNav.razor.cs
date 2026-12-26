using AiConvertor.Console.Api;
using Microsoft.AspNetCore.Components;

namespace AiConvertor.Console.Components.Shared;

/// <summary>
/// Bir ortamın sayfaları arasında gezinme (T-M8-08 Tasarım 4): tanım, değişkenler, dağıtım, revizyonlar, rota
/// çakışmaları, Worker'lar, loglar ve test konsolu. Her bağlantının sayfası vardır (dağıtım, revizyonlar ve Worker'lar
/// T-M8-10'da; loglar ve test konsolu T-M8-11'de; rota çakışmaları T-M10-09'da). İz sayfası bir kayda bağlıdır; menüde
/// yer almaz, log tablosundan ve test sonucundan açılır.
/// </summary>
public partial class EnvironmentNav
{
    /// <summary>Ortamın adı (kaçışsız); sayfa onu <see cref="JsonEditor.IsPathSegment"/> ile denetlemiştir.</summary>
    [Parameter]
    [EditorRequired]
    public string Name { get; set; } = "";

    // Yol şablonu konsol yoludur; ad, /v1 yollarındaki gibi ApiPath ile tek parça olarak kaçışlanır.
    private string Link(string template) => ApiPath.Format(template, Name);
}
