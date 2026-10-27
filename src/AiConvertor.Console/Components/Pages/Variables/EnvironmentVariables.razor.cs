using AiConvertor.Console.Api;
using AiConvertor.Console.Components.Shared;
using Microsoft.AspNetCore.Components;

namespace AiConvertor.Console.Components.Pages.Variables;

/// <summary>
/// Ortama özel değişkenler (T-M8-08 Tasarım 4, 5; FR-17.2): <see cref="EnvironmentNav"/> ve ortamın kapsamının
/// <see cref="VariableTable"/>'ı (<c>/v1/environments/{ad}/variables</c>). Ortam yoksa liste 404'tür ve sayfa da 404
/// olur; ad bir yol parçası olamıyorsa <c>/v1</c> çağrılmadan 404'tür.
/// </summary>
public partial class EnvironmentVariables
{
    /// <summary>Ortamın adı (yol parametresi).</summary>
    [Parameter]
    public string EnvironmentName { get; set; } = "";

    [Inject]
    private NavigationManager Navigation { get; set; } = default!;

    private bool Valid { get; set; }

    private string Collection => ApiPath.Format("/v1/environments/{0}/variables", EnvironmentName);

    protected override void OnInitialized()
    {
        Valid = JsonEditor.IsPathSegment(EnvironmentName);
        if (!Valid)
        {
            Navigation.NotFound();
        }
    }
}
