using Microsoft.AspNetCore.Components;

namespace AiConvertor.Console.Components.Pages;

/// <summary>
/// Konsolun 404 sayfası: başka bir sayfayla eşleşmeyen her <c>/console</c> yolu buraya düşer ve yanıt 404'tür. Oturum
/// istemez (T-M8-07 <c>ConsolePage</c> izin listesi).
/// </summary>
public partial class NotFound
{
    /// <summary>Eşleşmeyen yolun geri kalanı; sayfa kullanmaz.</summary>
    [Parameter]
    public string? Path { get; set; }

    [Inject]
    private NavigationManager Navigation { get; set; } = default!;

    protected override void OnInitialized() => Navigation.NotFound();
}
