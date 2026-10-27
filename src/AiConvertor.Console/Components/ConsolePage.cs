using AiConvertor.Console.Api;
using AiConvertor.Console.Session;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Components;

/// <summary>
/// Oturum isteyen konsol sayfalarının tabanı (T-M8-07 Tasarım 4; K-037 (c)). Yönlendirilebilir her konsol bileşeni bundan
/// türer; izin listesi <c>Login</c> ve <c>NotFound</c>'tır (Architecture.Tests <c>ConsoleUsageTests</c>).
/// <list type="bullet">
/// <item>Oturumsuz istek bu sayfaya ulaşmaz (T-M8-DZ-02): <see cref="ConsoleSessionGate"/> onu render'dan, antiforgery'den
/// ve form okumasından önce yanıtlar. Çerez varsa silinir ve yanıt 302 <c>/console/login?return=&lt;yol+sorgu&gt;</c>'dur
/// (dönüş adresi <c>/console</c> ise ya da sayfa <see cref="NoLoginReturnAttribute"/> taşıyorsa parametresiz).</item>
/// <item>Sayfanın oturumsuz dalları savunmadır ve aynı yönlendirmeyi yapar: POST dışındaki istekte sayfa işlenmez,
/// olay işleyicisi çalışmaz.</item>
/// <item>Herhangi bir <c>/v1</c> 401'inde çerez silinir ve aynı yönlendirme yapılır: <see cref="ManagementApiClient"/>
/// 401'de <see cref="SessionExpiredException"/> fırlatır; statik SSR onu yönlendirmeye çevirir. Kural sayfanın alt
/// bileşenlerinin <c>/v1</c> çağrılarında da geçerlidir. Yanıt gövdesizdir (<c>RedirectBodyGuard</c>).</item>
/// </list>
/// </summary>
public abstract class ConsolePage : ComponentBase, IHandleEvent
{
    /// <summary>Statik SSR'da isteğin bağlamı.</summary>
    [CascadingParameter]
    public HttpContext? HttpContext { get; set; }

    [Inject]
    private protected ConsoleSession Session { get; set; } = default!;

    [Inject]
    private protected ManagementApiClient Api { get; set; } = default!;

    /// <summary><c>/v1</c> çağrılarının iptali: tarayıcı bağlantıyı kesince çağrı da biter.</summary>
    private protected CancellationToken Aborted => HttpContext?.RequestAborted ?? CancellationToken.None;

    /// <inheritdoc />
    public override Task SetParametersAsync(ParameterView parameters) =>
        Session.Current is null && !IsPost(parameters)
            ? Task.FromException(Expire())
            : base.SetParametersAsync(parameters);

    /// <summary>
    /// <see cref="ComponentBase"/>'in olay işleyişidir (olaydan sonra ve işleyici bitince yeniden render). Tek fark: oturum
    /// yoksa işleyici çağrılmaz ve girişe yönlendirme fırlar.
    /// </summary>
    Task IHandleEvent.HandleEventAsync(EventCallbackWorkItem callback, object? arg)
    {
        if (Session.Current is null)
        {
            return Task.FromException(Expire());
        }

        var task = callback.InvokeAsync(arg);
        var pending = task.Status is not (TaskStatus.RanToCompletion or TaskStatus.Canceled);
        StateHasChanged();
        return pending ? RenderOnCompletionAsync(task) : Task.CompletedTask;
    }

    private async Task RenderOnCompletionAsync(Task task)
    {
        try
        {
            await task;
        }
        catch when (task.IsCanceled)
        {
            return;
        }

        StateHasChanged();
    }

    // Dönüş adresi kuralı kapınınkiyle aynıdır (tek kaynak).
    private SessionExpiredException Expire() => Session.Expire(ConsoleSessionGate.ReturnsAfterLogin(GetType()));

    // Bağlam yoksa POST sayılmaz: oturumsuz istek sayfa işlenmeden yönlenir (fail-closed).
    private static bool IsPost(ParameterView parameters) =>
        parameters.TryGetValue<HttpContext?>(nameof(HttpContext), out var context)
        && context is not null
        && HttpMethods.IsPost(context.Request.Method);
}
