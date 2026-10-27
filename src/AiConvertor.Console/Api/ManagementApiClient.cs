using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Auth;
using AiConvertor.Api.Contracts.Problems;
using AiConvertor.Console.Session;
using AiConvertor.Core.Security;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Api;

/// <summary>
/// Konsolun <c>/v1</c> istemcisi (T-M8-07 Tasarım 1; K-037 (b)): istekler paylaşılan yerel API kanalından
/// (<see cref="ConsoleApiChannel"/>) gider. Oturum varsa <c>Authorization: Bearer</c> <see cref="ConsoleSession"/>'dan
/// yazılır; giriş isteği token taşımaz. Üyelerin imzaları <c>System.Net.Http</c> ve <c>System.Net.Sockets</c> tipi taşımaz
/// (Architecture.Tests <c>ConsoleUsageTests</c>).
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>Yol <c>/v1/</c> ile başlar; kaçışlı ASCII'dir (boşluk, denetim karakteri, <c>\</c> ve <c>#</c> yok) ve <c>//</c>
/// içermez. Sorgudan önceki kısımda <c>..</c>, <c>.</c> segmenti ve nokta kaçışı (<c>%2e</c>) yoktur. Aksi
/// <see cref="ArgumentException"/>'dır. Yol parçaları <see cref="ApiPath.Format"/> ile kaçışlanır.</item>
/// <item>Giriş dışındaki her isteğin 401'i yanıt olarak dönmez: oturum çerezi silinir ve giriş sayfasına yönlendirme
/// (<see cref="SessionExpiredException"/>) fırlar. <c>ConsolePage</c>'in 401 kuralı böylece alt bileşenlerde de
/// geçerlidir.</item>
/// <item>JSON istek gövdesi <see cref="RequestBody"/> ile yazılır (T-M8-DZ-11; K-037 (b)): ASCII dışı harfler ve HTML'e
/// duyarlı karakterler kaçışlanmaz. Gövde ucun sunucu sınırını aşarsa istek gönderilmez; sınırı çağıran uç başına
/// adlandırılmış sınırlardan seçer (<see cref="RequestBodyLimit.Default"/>, <see cref="RequestBodyLimit.Login"/>,
/// <see cref="RequestBodyLimit.Import"/>, <see cref="RequestBodyLimit.TestRequest"/>; 8M4-4). Aşımda
/// yanıt yerel 413'tür. Snapshot biçimli metin (<see cref="SendJsonTextAsync"/>) olduğu gibi gider.</item>
/// <item>Yanıt <see cref="ManagementJsonContext.Client"/> ile okunur (bilinmeyen alanlar yok sayılır). 4xx/5xx gövdesi
/// <see cref="ProblemBody"/>'ye okunur; okunamazsa <see cref="ApiResponse.Problem"/> null'dır.</item>
/// <item>İstek süresi sınırı yoktur; sayfa isteği iptal edilince (<c>RequestAborted</c>) <c>/v1</c> çağrısı da
/// iptal edilir.</item>
/// </list>
/// </remarks>
internal sealed class ManagementApiClient(ConsoleApiChannel channel, ConsoleSession session, ConsoleRelayKey relayKey)
{
    /// <summary>Giriş ucu.</summary>
    internal const string LoginPath = "/v1/auth/login";

    private const string ApiPrefix = "/v1/";
    private const string JsonMediaType = "application/json";

    /// <summary>Gövdesiz istek.</summary>
    /// <param name="ifMatch">Varsa <c>If-Match</c> değeri (ör. <c>"abc"</c>); geçerli bir entity tag olmalıdır.</param>
    /// <exception cref="ArgumentException">Yol ya da <paramref name="ifMatch"/> geçersiz.</exception>
    /// <exception cref="SessionExpiredException">Yanıt 401.</exception>
    internal Task<ApiResponse> SendAsync(ApiMethod method, string path, string? ifMatch,
        CancellationToken cancellationToken) =>
        SendAsync(Create(method, path, ifMatch), login: false, cancellationToken);

    /// <summary>GET; 2xx gövdesi <paramref name="typeInfo"/> ile okunur.</summary>
    /// <param name="typeInfo"><see cref="ManagementJsonContext.Client"/>'ın tip bilgisi.</param>
    /// <exception cref="ArgumentException">Yol geçersiz ya da tip bilgisi istemci bağlamından değil.</exception>
    /// <exception cref="SessionExpiredException">Yanıt 401.</exception>
    /// <exception cref="JsonException">2xx gövdesi tipe uymuyor.</exception>
    internal async Task<ApiResponse<T>> GetAsync<T>(string path, JsonTypeInfo<T> typeInfo,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(typeInfo);
        if (!ReferenceEquals(typeInfo.Options, ManagementJsonContext.Client.Options))
        {
            throw new ArgumentException("Responses are read with ManagementJsonContext.Client.", nameof(typeInfo));
        }

        var response = await SendAsync(Create(ApiMethod.Get, path, ifMatch: null), login: false, cancellationToken);
        return WithValue(response, typeInfo);
    }

    /// <summary>
    /// Gövdesi <paramref name="typeInfo"/> ile JSON'a yazılan istek; sınır <see cref="RequestBodyLimit.Default"/>'tur.
    /// </summary>
    /// <param name="typeInfo"><see cref="ManagementJsonContext.Default"/>'un tip bilgisi.</param>
    /// <returns>Yanıt; gövde sınırı aşarsa istek gönderilmez ve yanıt yerel 413'tür.</returns>
    /// <exception cref="ArgumentException">
    /// Yol ya da <paramref name="ifMatch"/> geçersiz ya da tip bilgisi <see cref="ManagementJsonContext.Default"/>'tan değil.
    /// </exception>
    /// <exception cref="SessionExpiredException">Yanıt 401.</exception>
    internal Task<ApiResponse> SendJsonAsync<TBody>(ApiMethod method, string path, TBody body,
        JsonTypeInfo<TBody> typeInfo, string? ifMatch, CancellationToken cancellationToken) =>
        SendJsonAsync(method, path, body, typeInfo, ifMatch, RequestBodyLimit.Default, cancellationToken);

    /// <summary>
    /// Gövdesi <paramref name="typeInfo"/> ile istek kodlayıcısında (<see cref="RequestBody"/>) yazılan istek. Önce yol ve
    /// <paramref name="ifMatch"/> denetlenir, sonra gövde yazılır, en son istek nesnesi kurulur (8G4-1): geçersiz yol büyük
    /// gövdede de istisnadır ve serileştirme istisnası istek nesnesi bırakmaz.
    /// </summary>
    /// <param name="typeInfo"><see cref="ManagementJsonContext.Default"/>'un tip bilgisi.</param>
    /// <param name="limit">Ucun sunucudaki gövde sınırı.</param>
    /// <returns>
    /// Yanıt; gövde <paramref name="limit"/>'i aşarsa istek gönderilmez ve yanıt yerel 413'tür (gövde boş, problem yok).
    /// </returns>
    /// <exception cref="ArgumentException">
    /// Yol ya da <paramref name="ifMatch"/> geçersiz ya da tip bilgisi <see cref="ManagementJsonContext.Default"/>'tan değil.
    /// </exception>
    /// <exception cref="SessionExpiredException">Yanıt 401.</exception>
    internal Task<ApiResponse> SendJsonAsync<TBody>(ApiMethod method, string path, TBody body,
        JsonTypeInfo<TBody> typeInfo, string? ifMatch, RequestBodyLimit limit, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(typeInfo);
        var target = ValidateTarget(path, ifMatch, out var tag);
        if (RequestBody.Serialize(body, typeInfo, limit) is not { } bytes)
        {
            return Task.FromResult(PayloadTooLarge());
        }

        var request = Create(method, target, tag);
        request.Content = JsonContent(bytes);
        return SendAsync(request, login: false, cancellationToken);
    }

    /// <summary>
    /// Alanları bu sırayla dize olarak taşıyan JSON nesnesi gövdeli istek (ör. yeni ortam:
    /// <c>{"name","type","protocol_family"}</c>). Kodlayıcı ve denetim sırası <c>SendJsonAsync</c>'teki gibidir; sınır
    /// <see cref="RequestBodyLimit.Default"/>'tur.
    /// </summary>
    /// <returns>Yanıt; gövde sınırı aşarsa istek gönderilmez ve yanıt yerel 413'tür.</returns>
    /// <exception cref="ArgumentException">Yol geçersiz.</exception>
    /// <exception cref="SessionExpiredException">Yanıt 401.</exception>
    internal Task<ApiResponse> SendJsonFieldsAsync(ApiMethod method, string path,
        IReadOnlyList<(string Name, string Value)> fields, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(fields);
        var target = ValidateTarget(path, ifMatch: null, out _);
        if (RequestBody.SerializeFields(fields, RequestBodyLimit.Default) is not { } bytes)
        {
            return Task.FromResult(PayloadTooLarge());
        }

        var request = Create(method, target, tag: null);
        request.Content = JsonContent(bytes);
        return SendAsync(request, login: false, cancellationToken);
    }

    /// <summary>
    /// Snapshot biçimli gövde: JSON metni olduğu gibi gider (<c>application/json; charset=utf-8</c>); doğrulama
    /// sunucudadır (K-037 (g)).
    /// </summary>
    /// <exception cref="ArgumentException">Yol ya da <paramref name="ifMatch"/> geçersiz.</exception>
    /// <exception cref="SessionExpiredException">Yanıt 401.</exception>
    internal Task<ApiResponse> SendJsonTextAsync(ApiMethod method, string path, string json, string? ifMatch,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(json);
        var request = Create(method, path, ifMatch);
        request.Content = new StringContent(json, Encoding.UTF8, JsonMediaType);
        return SendAsync(request, login: false, cancellationToken);
    }

    /// <summary>
    /// <c>POST /v1/auth/login</c> (T-M8-07 Tasarım 5; K-037 (d)): token göndermez; aktarım anahtarını
    /// (<see cref="ConsoleRelayHeaders.Key"/>) her zaman, tarayıcı bağlantısının uzak ve yerel adresini ikisi de varsa
    /// <see cref="ConsoleRelayHeaders.Client"/> ve <see cref="ConsoleRelayHeaders.Local"/> başlıklarında iletir.
    /// Tarayıcının başlıkları iletilmez: istek yalnız bu başlıkları ve gövdeyi taşır. 401 yanıt olarak döner. Gövde
    /// istek kodlayıcısıyla ve <see cref="RequestBodyLimit.Login"/> ile yazılır: sınır sunucunun giriş sınırıdır
    /// (<see cref="AiConvertor.Api.Contracts.Common.ManagementRequestLimits.LoginBodyBytes"/>, 8 192 bayt). Aşımda yanıt
    /// yerel 413'tür ve <c>/v1/auth/login</c> çağrılmaz.
    /// </summary>
    internal async Task<ApiResponse<TokenResponse>> LoginAsync(LoginRequest request, IPAddress? client,
        IPAddress? local, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var target = Target(LoginPath);
        if (RequestBody.Serialize(request, ManagementJsonContext.Default.LoginRequest, RequestBodyLimit.Login)
            is not { } body)
        {
            return WithValue(PayloadTooLarge(), ManagementJsonContext.Client.TokenResponse);
        }

        var message = new HttpRequestMessage(HttpMethod.Post, target) { Content = JsonContent(body) };
        message.Headers.Add(ConsoleRelayHeaders.Key, relayKey.HeaderValue);
        if (client is not null && local is not null)
        {
            message.Headers.Add(ConsoleRelayHeaders.Client, client.ToString());
            message.Headers.Add(ConsoleRelayHeaders.Local, local.ToString());
        }

        var response = await SendAsync(message, login: true, cancellationToken);
        return WithValue(response, ManagementJsonContext.Client.TokenResponse);
    }

    private HttpRequestMessage Create(ApiMethod method, string path, string? ifMatch)
    {
        var target = ValidateTarget(path, ifMatch, out var tag);
        return Create(method, target, tag);
    }

    // Yol ve If-Match denetimi (8G4-1): istek nesnesinden önce çalışır; gövdeli istekte gövde ikisinin arasında yazılır.
    private Uri ValidateTarget(string path, string? ifMatch, out EntityTagHeaderValue? tag)
    {
        var target = Target(path);
        tag = null;
        if (ifMatch is not null && !EntityTagHeaderValue.TryParse(ifMatch, out tag))
        {
            throw new ArgumentException("If-Match must be an entity tag.", nameof(ifMatch));
        }

        return target;
    }

    // Oturumun token'ı yalnız buradan, yalnız Authorization başlığına yazılır.
    private HttpRequestMessage Create(ApiMethod method, Uri target, EntityTagHeaderValue? tag)
    {
        var request = new HttpRequestMessage(ToHttpMethod(method), target);
        if (tag is not null)
        {
            request.Headers.IfMatch.Add(tag);
        }

        if (session.Current is { } ticket)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", ticket.Token);
        }

        return request;
    }

    private async Task<ApiResponse> SendAsync(HttpRequestMessage request, bool login,
        CancellationToken cancellationToken)
    {
        using (request)
        using (var response = await channel.Invoker.SendAsync(request, cancellationToken))
        {
            var status = (int)response.StatusCode;
            if (status == StatusCodes.Status401Unauthorized && !login)
            {
                throw session.Expire();
            }

            var body = await response.Content.ReadAsStringAsync(cancellationToken);
            return new ApiResponse
            {
                Status = status,
                ETag = response.Headers.ETag?.ToString(),
                Location = response.Headers.Location?.OriginalString,
                RetryAfter = response.Headers.RetryAfter?.Delta is { } delta
                    ? (int)Math.Clamp(Math.Ceiling(delta.TotalSeconds), 0, int.MaxValue)
                    : null,
                Body = body,
                Problem = status >= StatusCodes.Status400BadRequest ? ReadProblem(body) : null,
            };
        }
    }

    private Uri Target(string path)
    {
        ValidatePath(path);
        return new Uri(channel.BaseAddress, path);
    }

    // Yol koruması (T-M8-07 Tasarım 1): Uri ve sunucu nokta segmentlerini ve ters bölüyü üst yola çözer; istek hedefi
    // böylece çağıranın yazdığı uçtan başka bir uca kaymaz.
    private static void ValidatePath(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (!path.StartsWith(ApiPrefix, StringComparison.Ordinal))
        {
            throw new ArgumentException("The path must start with /v1/.", nameof(path));
        }

        for (var i = 0; i < path.Length; i++)
        {
            var c = path[i];
            if (c is < '!' or > '~' or '\\' or '#' || (c == '/' && i > 0 && path[i - 1] == '/'))
            {
                throw new ArgumentException("The path must be escaped ASCII without '\\', '#' or '//'.", nameof(path));
            }
        }

        var query = path.IndexOf('?', StringComparison.Ordinal);
        var resource = query < 0 ? path.AsSpan() : path.AsSpan(0, query);
        if (resource.Contains("..", StringComparison.Ordinal)
            || resource.Contains("%2e", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("The path must not contain '..' or an escaped dot.", nameof(path));
        }

        foreach (var range in resource.Split('/'))
        {
            if (resource[range] is ".")
            {
                throw new ArgumentException("The path must not contain a '.' segment.", nameof(path));
            }
        }
    }

    private static ProblemBody? ReadProblem(string body)
    {
        try
        {
            return JsonSerializer.Deserialize(body, ManagementJsonContext.Client.ProblemBody);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static ApiResponse<T> WithValue<T>(ApiResponse response, JsonTypeInfo<T> typeInfo) => new()
    {
        Status = response.Status,
        ETag = response.ETag,
        Location = response.Location,
        RetryAfter = response.RetryAfter,
        Body = response.Body,
        Problem = response.Problem,
        Value = response.IsSuccess && response.Body.Length > 0
            ? JsonSerializer.Deserialize(response.Body, typeInfo)
            : default,
    };

    // Yerel 413 (T-M8-DZ-11 Tasarım 3): sunucu gövdeyi kesin reddederdi; kanal çağrılmaz, log yazılmaz, ERR kodu ve
    // korelasyon kimliği üretilmez. Hata görünümünün başlığı durumun sayfa metnidir (error.page.413).
    private static ApiResponse PayloadTooLarge() => new() { Status = StatusCodes.Status413PayloadTooLarge, Body = "" };

    private static ByteArrayContent JsonContent(byte[] body)
    {
        var content = new ByteArrayContent(body);
        content.Headers.ContentType = new MediaTypeHeaderValue(JsonMediaType, Encoding.UTF8.WebName);
        return content;
    }

    private static HttpMethod ToHttpMethod(ApiMethod method) => method switch
    {
        ApiMethod.Get => HttpMethod.Get,
        ApiMethod.Post => HttpMethod.Post,
        ApiMethod.Put => HttpMethod.Put,
        ApiMethod.Delete => HttpMethod.Delete,
        _ => throw new ArgumentOutOfRangeException(nameof(method), method, "Unknown API method."),
    };
}
