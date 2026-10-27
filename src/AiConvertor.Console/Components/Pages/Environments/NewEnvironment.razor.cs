using AiConvertor.Console.Api;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Components.Pages.Environments;

/// <summary>
/// Yeni ortam formu (T-M8-08 Tasarım 3; FR-20, MR-4): ad, tip (<c>test</c> | <c>production</c>) ve protokol ailesi
/// (<c>http</c> | <c>grpc</c> | <c>http_ws</c>). Gövde <c>{"name","type","protocol_family"}</c>'dir ve
/// <c>POST /v1/environments</c>'e gider; doğrulama sunucudadır. Gövde <c>/v1</c> istemcisinin kodlayıcısıyla ve
/// varsayılan sınırıyla yazılır (<see cref="ManagementApiClient.SendJsonFieldsAsync"/>; aşımda yerel 413). 201 → 302
/// <c>/console/environments/{ad}</c>. Öteki yanıt hata görünümüdür (ör. 409 ERR-604, 422 <c>$.name</c>); girilen
/// değerler formda kalır.
/// </summary>
/// <remarks>
/// <c>/console/environments/new</c> yolu ortam yolundan önce eşleşir: <c>new</c> adlı ortamın tanım sayfası bu yoldan
/// açılmaz (docs/konsol.md "Ortamlar ve değişkenler").
/// </remarks>
public partial class NewEnvironment
{
    private const string FormName = "environment-new";
    private const string TypeTest = "test";
    private const string TypeProduction = "production";
    private const string ProtocolHttp = "http";
    private const string ProtocolGrpc = "grpc";
    private const string ProtocolHttpWs = "http_ws";

    [SupplyParameterFromForm(Name = "name", FormName = FormName)]
    private string? Name { get; set; }

    [SupplyParameterFromForm(Name = "type", FormName = FormName)]
    private string? EnvironmentType { get; set; }

    [SupplyParameterFromForm(Name = "protocol_family", FormName = FormName)]
    private string? ProtocolFamily { get; set; }

    private ApiResponse? Failure { get; set; }

    private async Task CreateAsync()
    {
        var response = await Api.SendJsonFieldsAsync(ApiMethod.Post, "/v1/environments",
            [("name", Name ?? ""), ("type", EnvironmentType ?? ""), ("protocol_family", ProtocolFamily ?? "")], Aborted);
        if (response.Status == StatusCodes.Status201Created)
        {
            throw new NavigationException(ApiPath.Format("/console/environments/{0}", Name ?? ""));
        }

        Failure = response;
    }
}
