using System.Buffers;
using System.Globalization;
using System.Text.Json;
using AiConvertor.Core.Configuration;
using AiConvertor.Identity;
using AiConvertor.Identity.Tokens;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;

namespace AiConvertor.Policies.Authentication;

/// <summary>
/// Worker'ın ayrılmış önekteki kimlik uçları (K-013, K-028; docs/kimlik.md "Worker kimlik uçları"): token
/// (<c>client_credentials</c>), JWKS ve introspect. Uçlar Worker'ın etkin kimlik diziniyle çalışır; kontrol düzlemine
/// sorulmaz, bu yüzden CP kapalıyken de token verilir (MR-1).
/// </summary>
/// <remarks>
/// Uçlar politika hattının, korelasyon kimliğinin ve bulkhead'in dışındadır; trafik dinleyicisine bağlantı Gateway'dedir.
/// Secret, token ve form gövdesi loga yazılmaz.
/// </remarks>
public sealed partial class WorkerIdentityEndpoints
{
    private const string JwksCacheControl = "public, max-age=300";

    private static readonly string RetryAfter = IdentityNotReady.RetryAfterSeconds.ToString(CultureInfo.InvariantCulture);

    private readonly IdentitySetActivator _activator;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<WorkerIdentityEndpoints> _logger;

    public WorkerIdentityEndpoints(IdentitySetActivator activator, TimeProvider timeProvider,
        ILogger<WorkerIdentityEndpoints> logger)
    {
        ArgumentNullException.ThrowIfNull(activator);
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentNullException.ThrowIfNull(logger);
        _activator = activator;
        _timeProvider = timeProvider;
        _logger = logger;
    }

    /// <summary>
    /// İsteği terminal olarak işler; öneki Gateway <see cref="ReservedPaths"/> ile ayırır. Uç yolları tam ve büyük/küçük
    /// harf duyarlı eşleşir; önekin altındaki diğer yollar gövdesiz 404'tür.
    /// </summary>
    public Task HandleAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var path = context.Request.Path.Value;
        if (string.Equals(path, ReservedPaths.TokenPath, StringComparison.Ordinal))
        {
            return HandleFormAsync(context, issue: true);
        }

        if (string.Equals(path, ReservedPaths.IntrospectPath, StringComparison.Ordinal))
        {
            return HandleFormAsync(context, issue: false);
        }

        if (string.Equals(path, ReservedPaths.JwksPath, StringComparison.Ordinal))
        {
            return HandleJwksAsync(context);
        }

        context.Response.StatusCode = StatusCodes.Status404NotFound;
        context.Response.Headers.CacheControl = TokenRequests.NoStore;
        return Task.CompletedTask;
    }

    private static void MethodNotAllowed(HttpResponse response, string allow)
    {
        response.StatusCode = StatusCodes.Status405MethodNotAllowed;
        response.Headers.Allow = allow;
        response.Headers.CacheControl = TokenRequests.NoStore;
    }

    // Sıra: yöntem, hazırlık, form, yöntem çakışması, uç parametreleri (400), istemci doğrulaması (401), işlem.
    private async Task HandleFormAsync(HttpContext context, bool issue)
    {
        var request = context.Request;
        var response = context.Response;
        var cancellationToken = context.RequestAborted;
        if (!HttpMethods.IsPost(request.Method))
        {
            MethodNotAllowed(response, HttpMethods.Post);
            return;
        }

        if (!_activator.IsActivated)
        {
            response.Headers.RetryAfter = RetryAfter;
            await TokenRequests.WriteErrorAsync(response, StatusCodes.Status503ServiceUnavailable,
                TokenRequests.TemporarilyUnavailable, cancellationToken).ConfigureAwait(false);
            return;
        }

        var form = await TokenRequests.ReadFormAsync(request, cancellationToken).ConfigureAwait(false);
        if (form is null)
        {
            await TokenRequests.WriteErrorAsync(response, StatusCodes.Status400BadRequest, TokenRequests.InvalidRequest,
                cancellationToken).ConfigureAwait(false);
            return;
        }

        var authorization = request.Headers.Authorization;
        var method = TokenRequests.GetMethod(authorization, form);
        var token = TokenRequests.Get(form, "token");
        var error = method == ClientAuthentication.Ambiguous ? TokenRequests.InvalidRequest
            : issue ? CheckTokenRequest(form)
            : token is null ? TokenRequests.InvalidRequest : null;
        if (error is not null)
        {
            await TokenRequests.WriteErrorAsync(response, StatusCodes.Status400BadRequest, error, cancellationToken)
                .ConfigureAwait(false);
            return;
        }

        // Doğrulama ve işlem aynı dizinle yapılır: istek ortasındaki etkinleştirme iki nesli karıştırmaz.
        var index = _activator.Current;
        var client = TokenRequests.Authenticate(index, method, authorization, form, out var wellFormed);
        if (client is null)
        {
            LogClientRejected(_logger, wellFormed);
            if (method == ClientAuthentication.Basic)
            {
                response.Headers.WWWAuthenticate = TokenRequests.BasicChallenge;
            }

            await TokenRequests.WriteErrorAsync(response, StatusCodes.Status401Unauthorized,
                TokenRequests.InvalidClient, cancellationToken).ConfigureAwait(false);
            return;
        }

        await (issue
            ? IssueAsync(response, index, client, cancellationToken)
            : IntrospectAsync(response, index, token!, cancellationToken)).ConfigureAwait(false);
    }

    private static string? CheckTokenRequest(Dictionary<string, StringValues> form) =>
        TokenRequests.Get(form, "grant_type") switch
        {
            null => TokenRequests.InvalidRequest,
            not "client_credentials" => TokenRequests.UnsupportedGrantType,
            _ => TokenRequests.Get(form, "scope") is null ? null : TokenRequests.InvalidScope,
        };

    private Task IssueAsync(HttpResponse response, IdentityIndex index, ClientIdentity client,
        CancellationToken cancellationToken)
    {
        // Savunma: istemcisi olan kümede etkin anahtar zorunludur (kimlik.md kural 11).
        if (!index.HasActiveSigningKey)
        {
            return TokenRequests.WriteErrorAsync(response, StatusCodes.Status503ServiceUnavailable,
                TokenRequests.TemporarilyUnavailable, cancellationToken);
        }

        var issued = AccessTokens.Issue(index, client, _timeProvider.GetUtcNow());
        var buffer = new ArrayBufferWriter<byte>(1_024);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("access_token"u8, issued.Token);
            writer.WriteString("token_type"u8, "Bearer"u8);
            writer.WriteNumber("expires_in"u8, issued.ExpiresIn);
            writer.WriteEndObject();
        }

        response.Headers.CacheControl = TokenRequests.NoStore;
        response.Headers.Pragma = "no-cache";
        return TokenRequests.WriteJsonAsync(response, StatusCodes.Status200OK, buffer.WrittenMemory, cancellationToken);
    }

    // RFC 7662: geçersiz her token yalnız {"active":false}'tur; neden yanıta yansımaz.
    private async Task IntrospectAsync(HttpResponse response, IdentityIndex index, string token,
        CancellationToken cancellationToken)
    {
        var result = await AccessTokens.ValidateAsync(index, token, _timeProvider.GetUtcNow(), cancellationToken)
            .ConfigureAwait(false);
        var buffer = new ArrayBufferWriter<byte>(512);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteBoolean("active"u8, result.IsValid);
            if (result.IsValid)
            {
                writer.WriteString("client_id"u8, result.ClientId);
                writer.WriteString("consumer"u8, result.ConsumerId);
                writer.WriteString("sub"u8, result.Subject);
                writer.WriteString("iss"u8, result.Issuer);
                writer.WriteString("aud"u8, result.Audience);
                writer.WriteNumber("exp"u8, result.ExpiresAt);
                writer.WriteNumber("iat"u8, result.IssuedAt);
                writer.WriteString("token_type"u8, "Bearer"u8);
            }

            writer.WriteEndObject();
        }

        response.Headers.CacheControl = TokenRequests.NoStore;
        await TokenRequests.WriteJsonAsync(response, StatusCodes.Status200OK, buffer.WrittenMemory, cancellationToken)
            .ConfigureAwait(false);
    }

    private Task HandleJwksAsync(HttpContext context)
    {
        var response = context.Response;
        var head = HttpMethods.IsHead(context.Request.Method);
        if (!head && !HttpMethods.IsGet(context.Request.Method))
        {
            MethodNotAllowed(response, "GET, HEAD");
            return Task.CompletedTask;
        }

        if (!_activator.IsActivated)
        {
            response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            response.Headers.RetryAfter = RetryAfter;
            response.Headers.CacheControl = TokenRequests.NoStore;
            return Task.CompletedTask;
        }

        var jwks = _activator.Current.JwksJson;
        response.Headers.CacheControl = JwksCacheControl;
        if (!head)
        {
            return TokenRequests.WriteJsonAsync(response, StatusCodes.Status200OK, jwks, context.RequestAborted);
        }

        response.StatusCode = StatusCodes.Status200OK;
        response.ContentType = TokenRequests.JsonContentType;
        response.ContentLength = jwks.Length;
        return Task.CompletedTask;
    }

    [LoggerMessage(Level = LogLevel.Debug, Message = "Client authentication failed; client_id well-formed: {WellFormed}.")]
    private static partial void LogClientRejected(ILogger logger, bool wellFormed);
}
