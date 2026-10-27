using System.Security.Claims;
using AiConvertor.Api.Contracts.Common;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.ControlPlane.Audit;
using AiConvertor.ControlPlane.Http;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Metadata;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Access;

/// <summary>Uç <c>admin</c> rolü ister.</summary>
internal sealed class RequireAdminMetadata
{
    public static RequireAdminMetadata Instance { get; } = new();
}

/// <summary>
/// Uç yöntemden bağımsız olarak <c>viewer</c> ve üstü rolü kabul eder (ör. <c>POST /v1/auth/logout</c>; K-037 (c)).
/// </summary>
internal sealed class RequireViewerMetadata
{
    public static RequireViewerMetadata Instance { get; } = new();
}

/// <summary>Uç oturum token'ı ister; API token'ı yetmez.</summary>
internal sealed class RequireUserSessionMetadata
{
    public static RequireUserSessionMetadata Instance { get; } = new();
}

/// <summary>
/// Yönetim API'sinin fail-closed yetkilendirmesi (docs/yonetim-api.md "Erişim"). Tek politika hem fallback hem
/// varsayılan politikadır: kimliği doğrulanmış çağıran ve <see cref="ManagementAccessRequirement"/>. Anonim uçlar yalnız
/// <c>AllowAnonymous()</c> işaretlileridir.
/// </summary>
internal static class ManagementAuthorization
{
    public static TBuilder RequireAdmin<TBuilder>(this TBuilder builder) where TBuilder : IEndpointConventionBuilder =>
        builder.WithMetadata(RequireAdminMetadata.Instance);

    public static TBuilder RequireViewer<TBuilder>(this TBuilder builder) where TBuilder : IEndpointConventionBuilder =>
        builder.WithMetadata(RequireViewerMetadata.Instance);

    public static TBuilder RequireUserSession<TBuilder>(this TBuilder builder) where TBuilder : IEndpointConventionBuilder =>
        builder.WithMetadata(RequireUserSessionMetadata.Instance);

    /// <summary>Token şemasını, politikayı ve 401/403 yanıt işleyicisini kaydeder.</summary>
    public static void AddManagementAccess(IServiceCollection services)
    {
        services.AddAuthentication(TokenAuthenticationHandler.SchemeName)
            .AddScheme<AuthenticationSchemeOptions, TokenAuthenticationHandler>(
                TokenAuthenticationHandler.SchemeName, configureOptions: null);

        // Açık RequireAuthorization() da aynı kuralı alsın diye varsayılan politika da budur.
        var policy = new AuthorizationPolicyBuilder(TokenAuthenticationHandler.SchemeName)
            .RequireAuthenticatedUser()
            .AddRequirements(ManagementAccessRequirement.Instance)
            .Build();
        services.AddAuthorization(options =>
        {
            options.FallbackPolicy = policy;
            options.DefaultPolicy = policy;
        });
        services.Replace(ServiceDescriptor
            .Singleton<IAuthorizationMiddlewareResultHandler, ManagementAuthorizationResultHandler>());
    }

    /// <summary>
    /// Kimliği doğrulanmış çağıranın karar tablosu. <see cref="IHttpMethodMetadata"/> taşımayan uç (eşleşmeyen yol,
    /// çerçevenin 405 reddetme ucu) yalnız kimlik ister. Eşlenen uçta <see cref="RequireUserSessionMetadata"/> oturum
    /// token'ı, <see cref="RequireAdminMetadata"/> admin, <see cref="RequireViewerMetadata"/> yöntemden bağımsız viewer
    /// ister (ikisi birlikteyse admin, fail-closed); meta verisizde GET ve HEAD viewer, diğer yöntemler operator ister.
    /// Rolü okunamayan çağıran reddedilir.
    /// </summary>
    public static bool IsAllowed(Endpoint? endpoint, string method, ClaimsPrincipal user)
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentNullException.ThrowIfNull(user);
        var metadata = endpoint?.Metadata;
        if (metadata?.GetMetadata<IHttpMethodMetadata>() is null)
        {
            return true;
        }

        if (metadata.GetMetadata<RequireUserSessionMetadata>() is not null
            && !string.Equals(user.FindFirst(AccessClaims.TokenKind)?.Value, TokenKinds.Session, StringComparison.Ordinal))
        {
            return false;
        }

        var required = metadata.GetMetadata<RequireAdminMetadata>() is not null ? ManagementRole.Admin
            : metadata.GetMetadata<RequireViewerMetadata>() is not null ? ManagementRole.Viewer
            : HttpMethods.IsGet(method) || HttpMethods.IsHead(method) ? ManagementRole.Viewer
            : ManagementRole.Operator;
        return ManagementRoleNames.TryParse(user.FindFirst(AccessClaims.Role)?.Value, out var role) && role >= required;
    }

    /// <summary>401 ERR-701 ve <c>WWW-Authenticate: Bearer</c>; bütün 401 gövdeleri instance ve korelasyon dışında aynıdır.</summary>
    public static Task WriteUnauthenticatedAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        context.Response.Headers.WWWAuthenticate = TokenAuthenticationHandler.SchemeName;
        return ManagementProblems.WriteAsync(context, ManagementErrors.Unauthenticated);
    }
}

/// <summary>Rol ve token türü kuralı; kararı <see cref="ManagementAuthorization.IsAllowed"/> verir.</summary>
internal sealed class ManagementAccessRequirement : AuthorizationHandler<ManagementAccessRequirement>, IAuthorizationRequirement
{
    public static ManagementAccessRequirement Instance { get; } = new();

    public override string ToString() => "ManagementAccessRequirement: the caller's role and token kind permit the endpoint.";

    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context,
        ManagementAccessRequirement requirement)
    {
        // Kaynak HttpContext değilse karar verilemez; gereksinim karşılanmaz (fail-closed).
        if (context.Resource is HttpContext http
            && context.User.Identity?.IsAuthenticated == true
            && ManagementAuthorization.IsAllowed(http.GetEndpoint(), http.Request.Method, context.User))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

/// <summary>
/// Yetkilendirme sonucunu yazar. Kimliksiz çağıran 401 ERR-701 alır; audit yazılmaz, Information log yalnız korelasyon
/// kimliğini taşır. Kimliği doğrulanmış çağıranın 403 ERR-702'si kendi yazma işleminde <c>access.denied</c> audit'i
/// yazar: actor çağıran, hedef <c>&lt;YÖNTEM&gt; &lt;rota şablonu&gt;</c>, details <c>{}</c>. Satırlar token başına
/// <see cref="AuditBudget"/> ile sınırlıdır (K-025); bütçe aşılınca yanıt aynı 403'tür, satır yazılmaz.
/// </summary>
internal sealed partial class ManagementAuthorizationResultHandler(
    IConfigStore store, AuditBudget budget, ILogger<ManagementAuthorizationResultHandler> logger)
    : IAuthorizationMiddlewareResultHandler
{
    internal const string DeniedAction = "access.denied";

    public async Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy,
        PolicyAuthorizationResult authorizeResult)
    {
        if (authorizeResult.Succeeded)
        {
            await next(context);
            return;
        }

        if (authorizeResult.Challenged || context.User.Identity?.IsAuthenticated != true)
        {
            LogUnauthenticated(logger, CorrelationMiddleware.GetOrCreate(context));
            await ManagementAuthorization.WriteUnauthenticatedAsync(context);
            return;
        }

        // İstemci bağlantıyı keserek reddin audit'ini atlatamasın diye yazma iptal edilmez. Token kimliği talebi her
        // doğrulanmış çağıranda vardır; yoksa bütçe aktörle paylaşılır.
        var subject = context.User.FindFirst(AccessClaims.TokenId)?.Value
            ?? context.User.FindFirst(AccessClaims.Actor)?.Value ?? AuditLog.AnonymousActor;
        if (budget.TryConsume(DeniedAction, subject))
        {
            await using var transaction = await store.BeginAsync(StoreAccess.Write, CancellationToken.None);
            await AuditLog.AppendAsync(transaction, context, DeniedAction, DeniedTarget(context), null, CancellationToken.None);
            await transaction.CommitAsync(CancellationToken.None);
        }

        await ManagementProblems.WriteAsync(context, ManagementErrors.Forbidden);
    }

    /// <summary><c>&lt;YÖNTEM&gt; &lt;rota şablonu&gt;</c>; şablon yoksa sorgusuz yol.</summary>
    internal static string DeniedTarget(HttpContext context)
    {
        var template = (context.GetEndpoint() as RouteEndpoint)?.RoutePattern.RawText;
        return context.Request.Method + " " + (template ?? context.Request.Path.Value ?? "/");
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Request was not authenticated; correlation id {CorrelationId}.")]
    private static partial void LogUnauthenticated(ILogger logger, string correlationId);
}
