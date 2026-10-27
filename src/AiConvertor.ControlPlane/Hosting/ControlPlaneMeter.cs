namespace AiConvertor.ControlPlane.Hosting;

/// <summary>
/// Kontrol düzleminin tek Meter adı (5bM-7). Sayaçlar ve göstergeler bu adla uygulamanın <c>IMeterFactory</c>'sinden
/// kurulur; Meter'in ömrü fabrikanındır. Yönetim hattı (yanıt sayacı), iç senkron, yönetim sertifikası, ortam
/// sertifikalarının süre izleyicisi ve Worker durumu göstergesi aynı adı paylaşır. Araçlar yönetim portunun
/// <c>/metrics</c> ucunda yazılır (docs/gozlemlenebilirlik.md "Metrikler").
/// </summary>
internal static class ControlPlaneMeter
{
    public const string Name = "AiConvertor.ControlPlane";
}
