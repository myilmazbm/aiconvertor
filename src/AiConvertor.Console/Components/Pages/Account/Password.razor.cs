using System.Runtime.InteropServices;
using System.Security.Cryptography;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Auth;
using AiConvertor.Console.Api;
using Microsoft.AspNetCore.Components;

namespace AiConvertor.Console.Components.Pages.Account;

/// <summary>
/// Parola değişikliği (T-M8-07 Tasarım 7): alanlar mevcut, yeni ve yeni (tekrar) paroladır. Tekrar uyuşmazsa konsol
/// mesajı görünür ve <c>/v1</c> çağrılmaz. <c>POST /v1/auth/password</c>: 2xx başarı mesajı, öteki yanıt
/// <c>ProblemView</c>'dır (422'de yol satırları, ör. <c>$.current_password</c>). Parolalar sayfaya geri yazılmaz.
/// </summary>
public partial class Password
{
    [SupplyParameterFromForm(Name = "current_password", FormName = "password")]
    private string? Current { get; set; }

    [SupplyParameterFromForm(Name = "new_password", FormName = "password")]
    private string? New { get; set; }

    [SupplyParameterFromForm(Name = "new_password_repeat", FormName = "password")]
    private string? Repeat { get; set; }

    private string? Message { get; set; }

    private ApiResponse? Failure { get; set; }

    private async Task SubmitAsync()
    {
        var change = new PasswordChangeRequest { CurrentPassword = Current ?? "", NewPassword = New ?? "" };
        var repeat = Repeat ?? "";
        (Current, New, Repeat) = (null, null, null);

        // Parola karşılaştırması sabit zamanlıdır (secret kuralı).
        if (!CryptographicOperations.FixedTimeEquals(
                MemoryMarshal.AsBytes(change.NewPassword.AsSpan()), MemoryMarshal.AsBytes(repeat.AsSpan())))
        {
            Message = T["password.mismatch"];
            return;
        }

        var response = await Api.SendJsonAsync(ApiMethod.Post, "/v1/auth/password", change,
            ManagementJsonContext.Default.PasswordChangeRequest, null, Aborted);
        if (response.IsSuccess)
        {
            Message = T["password.changed"];
        }
        else
        {
            Failure = response;
        }
    }
}
