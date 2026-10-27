using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Auth;
using AiConvertor.Api.Contracts.Common;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.Api.Contracts.Problems;
using AiConvertor.ControlPlane.Audit;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Hosting;
using AiConvertor.ControlPlane.Http;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Security;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Access;

/// <summary>
/// Erişim uçları (docs/yonetim-api.md "Erişim"): giriş, çıkış, parola değişikliği ve token yönetimi. Parola doğrulaması ve
/// hash'i <see cref="LoginGate"/>'ten geçer; giriş (kullanıcı, istemci anahtarı) başına <see cref="LoginThrottle"/> ile,
/// başarısız giriş audit'i kullanıcı başına <see cref="AuditBudget"/> ile sınırlanır (K-025). Parola, token, secret, hash ve
/// konsol aktarım başlıkları loglara, audit'e ve hata gövdesine yazılmaz.
/// </summary>
/// <remarks>
/// <paramref name="relayKey"/> konsol girişi aktarımının anahtarıdır (K-025 2026-10-17 eki, K-037 (d)); DI'a konsol
/// kaydeder (<c>AddManagementConsole</c>). Yoksa aktarım başlıkları hiç okunmaz.
/// </remarks>
internal sealed partial class AccessEndpoints(
    IConfigStore store,
    TokenService tokens,
    IPasswordHasher hasher,
    PasswordHashingOptions hashing,
    LoginGate gate,
    LoginThrottle throttle,
    AuditBudget budget,
    ControlPlaneOptions options,
    TimeProvider time,
    ILogger<AccessEndpoints> logger,
    ConsoleRelayKey? relayKey = null)
{
    internal const string LoginAction = "auth.login";
    internal const string LoginFailedAction = "auth.login_failed";
    internal const string LogoutAction = "auth.logout";
    internal const string PasswordChangeAction = "auth.password_change";
    internal const string TokenCreateAction = "token.create";
    internal const string TokenRevokeAction = "token.revoke";

    internal const int DefaultExpiresInDays = 90;
    internal const int MaxExpiresInDays = 365;
    internal const int MaxNameLength = 200;
    internal const int MinPasswordLength = 12;
    internal const int MaxPasswordLength = 128;

    /// <summary>
    /// Aktarılan adres başlığının en büyük uzunluğu (K-025 2026-10-18 eki): en uzun IPv6 metni (IPv4 kuyruklu) 45
    /// karakterdir; kapsam kimliği (<c>%</c> ve en çok 10 hane) 11 karakter ekler.
    /// </summary>
    internal const int MaxRelayedAddressLength = 45 + 11;

    private const string JsonContentType = "application/json; charset=utf-8";

    public static void Map(RouteGroupBuilder v1)
    {
        ArgumentNullException.ThrowIfNull(v1);
        v1.MapPost("/auth/login", context => Resolve(context).LoginAsync(context)).AllowAnonymous();
        v1.MapPost("/auth/logout", context => Resolve(context).LogoutAsync(context)).RequireViewer().RequireUserSession();
        v1.MapPost("/auth/password", context => Resolve(context).ChangePasswordAsync(context))
            .RequireAdmin().RequireUserSession();
        v1.MapGet("/tokens", context => Resolve(context).ListTokensAsync(context)).RequireAdmin();
        v1.MapPost("/tokens", context => Resolve(context).CreateTokenAsync(context)).RequireAdmin();
        v1.MapDelete("/tokens/{id}", context => Resolve(context).DeleteTokenAsync(context)).RequireAdmin();
    }

    internal async Task LoginAsync(HttpContext context)
    {
        // Giriş anonimdir ve gövde kapıdan önce tamponlanır; meşru gövde 1 KiB'ın altındadır. Varsayılan 1 MiB sınırıyla
        // eşzamanlı kimliksiz istekler istek başına 1 MiB tutabilirdi.
        var request = await ManagementRequest.ReadDtoAsync(context, ManagementJsonContext.Default.LoginRequest,
            ManagementRequestLimits.LoginBodyBytes);
        var ct = context.RequestAborted;
        var name = request.Username;

        // İstemci anahtarı bağlantının uzak adresidir; iletilen başlıklar okunmaz (K-025). Yerel adres aynı makineden
        // gelen bağlantıyı tanır: dinleyici loopback dışı bir IP'ye bağlıyken de yerel kurtarma yolu açık kalır. Tek
        // istisna konsol girişi aktarımıdır (RelayedClientKey). Anahtar iki yolda da kapıdan önce hesaplanır: kapının
        // ayrılmış yuvasını yalnız giriş yolunun loopback anahtarı alır (9cG-3).
        var clientKey = LoginThrottle.ClientKey(context.Connection.RemoteIpAddress, context.Connection.LocalIpAddress);
        clientKey = RelayedClientKey(context.Request.Headers, clientKey) ?? clientKey;
        var reservedSlot = string.Equals(clientKey, LoginThrottle.LoopbackKey, StringComparison.Ordinal);
        var user = await ReadUserAsync(name, ct);
        if (user is null)
        {
            // Aynı iterasyonlu doğrulama yalnız PBKDF2 maliyetini eşitler; kullanıcının varlığını gizlemez (yanlış
            // parolanın audit yazımı ve kilit ayrışır; docs/yonetim-api.md "Giriş ve kısıtlama"). Audit yazılmaz.
            await gate.RunAsync(clientKey,
                () => hasher.Verify(request.Password, PasswordHasher.CreateUnusable(hashing.Iterations)), reservedSlot);
            await RejectLoginAsync(context);
            return;
        }

        if (throttle.LockedFor(name, clientKey) is { } remaining)
        {
            throw new ManagementProblemException(ManagementErrors.TooManyAttempts, retryAfter: remaining);
        }

        var valid = await gate.RunAsync(clientKey, () => hasher.Verify(request.Password, user.Value.User.PasswordHash),
            reservedSlot);
        var target = DocumentKinds.User + "/" + name;
        if (!valid)
        {
            throttle.RecordFailure(name, clientKey);

            // İstemci bağlantıyı keserek başarısız girişin audit'ini atlatamasın diye yazma iptal edilmez. Bütçe
            // aşılınca satır yazılmaz; yanıt aynıdır.
            if (budget.TryConsume(LoginFailedAction, name))
            {
                await using var transaction = await store.BeginAsync(StoreAccess.Write, CancellationToken.None);
                await transaction.AppendAuditAsync(
                    new AuditEntry(AuditLog.AnonymousActor, LoginFailedAction, target, "{}"), CancellationToken.None);
                await transaction.CommitAsync(CancellationToken.None);
            }

            await RejectLoginAsync(context);
            return;
        }

        if (!ManagementRoleNames.TryParse(user.Value.User.Role, out var role))
        {
            throw new InvalidOperationException("The stored user has an unknown role.");
        }

        var actor = "user:" + name;
        IssuedToken? issued = null;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            // Doğrulama işlem dışında sürer. Bu arada belge yazıldıysa (ör. parola değişikliği commit edildi ve diğer
            // oturumlar silindi) doğrulanan parola bayattır ve token üretilmez. İçerik değil sürüm karşılaştırılır: her
            // yazım doğrulamayı bayatlatır (fail-closed). Commit edilmeyen işlem dispose'da geri alınır.
            var current = await transaction.GetDocumentAsync(DocumentKinds.User, "", name, ct);
            if (current is not null && current.Version == user.Value.Stored.Version)
            {
                issued = await tokens.IssueAsync(transaction, TokenKinds.Session, TokenService.SessionName, role, name,
                    TokenService.SessionLifetime, actor, ct);
                await transaction.AppendAuditAsync(new AuditEntry(actor, LoginAction, target, "{}"), ct);
                await transaction.CommitAsync(ct);
            }
        }

        if (issued is null)
        {
            // Parola doğrulandığı anda doğruydu: deneme sayaca işlenmez, sayaç da sıfırlanmaz ve audit yazılmaz.
            await RejectLoginAsync(context);
            return;
        }

        // Sayaç yalnız token commit edildikten sonra sıfırlanır; commit başarısız olursa (istisna) sayaç korunur.
        throttle.Reset(name, clientKey);
        await WriteJsonAsync(context, StatusCodes.Status200OK, new TokenResponse
        {
            Token = issued.Token,
            TokenId = issued.Id,
            Role = issued.Document.Role,
            ExpiresAt = issued.Document.ExpiresAt,
        }, ManagementJsonContext.Default.TokenResponse);
    }

    /// <summary>
    /// <c>POST /v1/auth/logout</c> (viewer ve oturum token'ı; K-037 (c)): çağıranın token belgesi silinir ve
    /// <c>auth.logout</c> audit'i aynı yazma işleminde yazılır; 204. Silinecek oturum token'ı yoksa (token kimliği yok ya
    /// da token bu arada eşzamanlı çıkış, iptal veya parola değişikliğiyle silindi) kimlik bilgisi geçersizdir: yanıt
    /// açıkça 401 ERR-701 ve <c>WWW-Authenticate: Bearer</c>'dır, audit yazılmaz.
    /// </summary>
    internal async Task LogoutAsync(HttpContext context)
    {
        var ct = context.RequestAborted;
        var tokenId = context.User.FindFirst(AccessClaims.TokenId)?.Value;
        var deleted = false;
        if (tokenId is not null)
        {
            // Silinemeyen token'da işlem commit edilmeden dispose edilir; hiçbir şey yazılmaz.
            await using var transaction = await store.BeginAsync(StoreAccess.Write, ct);
            if (await transaction.TryDeleteDocumentAsync(DocumentKinds.Token, "", tokenId, null, ct))
            {
                await AuditLog.AppendAsync(transaction, context, LogoutAction, DocumentKinds.Token + "/" + tokenId, null,
                    ct);
                await transaction.CommitAsync(ct);
                deleted = true;
            }
        }

        // Yanıt yazma işlemi kapandıktan sonra yazılır: yavaş istemci yazma kilidini tutmaz.
        if (!deleted)
        {
            await ManagementAuthorization.WriteUnauthenticatedAsync(context);
            return;
        }

        context.Response.StatusCode = StatusCodes.Status204NoContent;
    }

    internal async Task ChangePasswordAsync(HttpContext context)
    {
        var request = await ManagementRequest.ReadDtoAsync(context, ManagementJsonContext.Default.PasswordChangeRequest);
        var ct = context.RequestAborted;
        var name = context.User.FindFirst(AccessClaims.User)?.Value;
        var tokenId = context.User.FindFirst(AccessClaims.TokenId)?.Value;
        if (name is null || tokenId is null)
        {
            throw new ManagementProblemException(ManagementErrors.Forbidden);
        }

        // Yeni parolanın kuralları PBKDF2'den önce denetlenir; geçersiz istek CPU harcatmaz.
        var newPassword = request.NewPassword;
        if (newPassword.Length is < MinPasswordLength or > MaxPasswordLength)
        {
            throw Invalid("$.new_password", ConfigErrorCodes.OutOfRange, "The new password must be 12 to 128 characters.");
        }

        if (CryptographicOperations.FixedTimeEquals(
                MemoryMarshal.AsBytes(newPassword.AsSpan()), MemoryMarshal.AsBytes(request.CurrentPassword.AsSpan())))
        {
            throw Invalid("$.new_password", ConfigErrorCodes.InvalidValue,
                "The new password must differ from the current password.");
        }

        var user = await ReadUserAsync(name, ct) ?? throw new ManagementProblemException(ManagementErrors.Forbidden);

        // Kapının anahtarı bağlantınınkidir: aktarım yalnız girişte okunur (K-025 2026-10-17 eki). Ayrılmış yuva yalnız
        // giriş yolundadır (9cG-3): konsoldan parola değiştiren uzak kullanıcının bağlantısı da loopback'tir ve kimlikli
        // bir sel yerel kurtarma girişini bekletebilirdi. Genel yuva doluysa yanıt kapı reddidir.
        var clientKey = LoginThrottle.ClientKey(context.Connection.RemoteIpAddress, context.Connection.LocalIpAddress);
        var newHash = await gate.RunAsync(clientKey, () =>
            hasher.Verify(request.CurrentPassword, user.User.PasswordHash) ? hasher.Hash(newPassword) : null,
            reservedSlot: false);
        if (newHash is null)
        {
            throw CurrentPasswordInvalid();
        }

        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            var updated = user.User with { PasswordHash = newHash, PasswordChangedAt = time.GetUtcNow() };

            // Doğrulamadan sonra parola başka bir istekle değiştiyse doğrulanan parola artık güncel değildir.
            if (await transaction.TryUpdateDocumentAsync(new DocumentWrite(DocumentKinds.User, "", name,
                    DocumentKinds.CurrentVersion, updated.ToJson()), user.Stored.Version, ct) is null)
            {
                throw CurrentPasswordInvalid();
            }

            foreach (var stored in await transaction.ListDocumentsAsync(DocumentKinds.Token, "", ct))
            {
                var token = TokenDocument.Read(stored, logger);
                if (!string.Equals(stored.Id, tokenId, StringComparison.Ordinal)
                    && string.Equals(token.Kind, TokenKinds.Session, StringComparison.Ordinal)
                    && string.Equals(token.User, name, StringComparison.Ordinal))
                {
                    await transaction.TryDeleteDocumentAsync(DocumentKinds.Token, "", stored.Id, stored.Version, ct);
                }
            }

            await AuditLog.AppendAsync(transaction, context, PasswordChangeAction, DocumentKinds.User + "/" + name, null, ct);
            await transaction.CommitAsync(ct);
        }

        DeleteInitialPasswordFile();
        context.Response.StatusCode = StatusCodes.Status204NoContent;
    }

    internal async Task ListTokensAsync(HttpContext context)
    {
        var ct = context.RequestAborted;
        IReadOnlyList<StoredDocument> documents;
        await using (var transaction = await store.BeginAsync(StoreAccess.Read, ct))
        {
            documents = await transaction.ListDocumentsAsync(DocumentKinds.Token, "", ct);
        }

        var now = time.GetUtcNow();
        var items = new List<ApiTokenResource>(documents.Count);
        foreach (var stored in documents)
        {
            var token = TokenDocument.Read(stored, logger);
            if (now < token.ExpiresAt)
            {
                items.Add(new ApiTokenResource
                {
                    Id = stored.Id,
                    Name = token.Name,
                    Role = token.Role,
                    Kind = token.Kind,
                    User = token.User,
                    CreatedAt = token.CreatedAt,
                    ExpiresAt = token.ExpiresAt,
                    CreatedBy = token.CreatedBy,
                });
            }
        }

        items.Sort(static (a, b) => a.CreatedAt.CompareTo(b.CreatedAt) is var order and not 0
            ? order
            : string.CompareOrdinal(a.Id, b.Id));
        await WriteJsonAsync(context, StatusCodes.Status200OK, new ResourceList<ApiTokenResource> { Items = items },
            ManagementJsonContext.Default.ResourceListApiTokenResource);
    }

    internal async Task CreateTokenAsync(HttpContext context)
    {
        var request = await ManagementRequest.ReadDtoAsync(context, ManagementJsonContext.Default.ApiTokenCreateRequest);
        var ct = context.RequestAborted;
        var errors = new List<ProblemError>(3);
        if (request.Name.Length is < 1 or > MaxNameLength || request.Name.Any(char.IsControl))
        {
            errors.Add(Error("$.name", ConfigErrorCodes.InvalidValue,
                "The name must be 1 to 200 characters without control characters."));
        }

        if (!ManagementRoleNames.TryParse(request.Role, out var role))
        {
            errors.Add(Error("$.role", ConfigErrorCodes.InvalidValue, "The role must be admin, operator or viewer."));
        }

        var days = request.ExpiresInDays ?? DefaultExpiresInDays;
        if (days is < 1 or > MaxExpiresInDays)
        {
            errors.Add(Error("$.expires_in_days", ConfigErrorCodes.OutOfRange, "The expiry must be 1 to 365 days."));
        }

        if (errors.Count > 0)
        {
            throw new ManagementProblemException(ManagementErrors.ValidationFailed, errors);
        }

        var actor = context.User.FindFirst(AccessClaims.Actor)?.Value
            ?? throw new InvalidOperationException("The caller has no actor claim.");
        IssuedToken issued;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            issued = await tokens.IssueAsync(transaction, TokenKinds.Api, request.Name, role, null,
                TimeSpan.FromDays(days), actor, ct);
            await AuditLog.AppendAsync(transaction, context, TokenCreateAction, DocumentKinds.Token + "/" + issued.Id,
                new Dictionary<string, object?> { ["role"] = issued.Document.Role, ["kind"] = TokenKinds.Api }, ct);
            await transaction.CommitAsync(ct);
        }

        context.Response.Headers.Location = "/v1/tokens/" + issued.Id;
        await WriteJsonAsync(context, StatusCodes.Status201Created, new ApiTokenCreated
        {
            Id = issued.Id,
            Name = issued.Document.Name,
            Role = issued.Document.Role,
            CreatedAt = issued.Document.CreatedAt,
            ExpiresAt = issued.Document.ExpiresAt,
            Token = issued.Token,
        }, ManagementJsonContext.Default.ApiTokenCreated);
    }

    internal async Task DeleteTokenAsync(HttpContext context)
    {
        var ct = context.RequestAborted;
        var id = context.Request.RouteValues["id"] as string ?? "";
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            if (id.Length == 0 || !await transaction.TryDeleteDocumentAsync(DocumentKinds.Token, "", id, null, ct))
            {
                throw new ManagementProblemException(ManagementErrors.NotFound);
            }

            await AuditLog.AppendAsync(transaction, context, TokenRevokeAction, DocumentKinds.Token + "/" + id, null, ct);
            await transaction.CommitAsync(ct);
        }

        context.Response.StatusCode = StatusCodes.Status204NoContent;
    }

    /// <summary>
    /// Konsol girişi aktarımı (K-025 2026-10-17 ve 2026-10-18 ekleri, K-037 (d)). Aktarım anahtarı kayıtlı değilse,
    /// bağlantının anahtarı <c>loopback</c> değilse ya da <see cref="ConsoleRelayHeaders.Key"/> tek değerli değil veya
    /// sabit zamanlı eşleşmiyorsa null döner: üç başlık yok sayılır ve bağlantının anahtarı kullanılır. Anahtar eşleşirse
    /// <see cref="ConsoleRelayHeaders.Client"/> ile <see cref="ConsoleRelayHeaders.Local"/>'ın her biri tek değerli, en çok
    /// <see cref="MaxRelayedAddressLength"/> karakter ve IP adresi olmalıdır; öyleyse istemci anahtarı
    /// <c>LoginThrottle.ClientKey(client, local)</c>'dır ve yerel kurtarma kuralı tek yerde kalır. Biri okunamazsa
    /// <see cref="LoginThrottle.UnknownKey"/> döner. Başlıklar loglanmaz.
    /// </summary>
    internal string? RelayedClientKey(IHeaderDictionary headers, string connectionKey)
    {
        if (relayKey is null
            || !string.Equals(connectionKey, LoginThrottle.LoopbackKey, StringComparison.Ordinal)
            || !headers.TryGetValue(ConsoleRelayHeaders.Key, out var key) || key.Count != 1
            || !relayKey.Matches(key[0]))
        {
            return null;
        }

        // Eşleşen anahtar isteğin konsoldan geldiğini kanıtlar ama tarayıcının adresi bilinmez: loopback'e düşmek uzak
        // bir tarayıcının yanlış girişlerini yerel kurtarma yoluna yazardı (G-4).
        return RelayedAddress(headers, ConsoleRelayHeaders.Client) is { } client
            && RelayedAddress(headers, ConsoleRelayHeaders.Local) is { } local
                ? LoginThrottle.ClientKey(client, local)
                : LoginThrottle.UnknownKey;
    }

    private static IPAddress? RelayedAddress(IHeaderDictionary headers, string name) =>
        headers.TryGetValue(name, out var values) && values.Count == 1
        && values[0] is { Length: > 0 and <= MaxRelayedAddressLength } text
        && IPAddress.TryParse(text, out var address)
            ? address
            : null;

    private static AccessEndpoints Resolve(HttpContext context) =>
        context.RequestServices.GetRequiredService<AccessEndpoints>();

    private static ProblemError Error(string path, string code, string message) =>
        new() { Path = path, Code = code, Message = message };

    private static ManagementProblemException Invalid(string path, string code, string message) =>
        new(ManagementErrors.ValidationFailed, [Error(path, code, message)]);

    private static ManagementProblemException CurrentPasswordInvalid() =>
        Invalid("$.current_password", ConfigErrorCodes.InvalidValue, "The current password is not correct.");

    private static Task WriteJsonAsync<T>(HttpContext context, int status, T value, JsonTypeInfo<T> typeInfo)
    {
        var body = JsonSerializer.SerializeToUtf8Bytes(value, typeInfo);
        var response = context.Response;
        response.StatusCode = status;
        response.ContentType = JsonContentType;
        response.ContentLength = body.Length;
        return response.Body.WriteAsync(body, context.RequestAborted).AsTask();
    }

    // Kullanıcı adı ordinal eşleşir (depo anahtarı); boş ad hiçbir kullanıcı değildir.
    private async Task<(StoredDocument Stored, UserDocument User)?> ReadUserAsync(string name, CancellationToken ct)
    {
        if (name.Length == 0)
        {
            return null;
        }

        await using var transaction = await store.BeginAsync(StoreAccess.Read, ct);
        var stored = await transaction.GetDocumentAsync(DocumentKinds.User, "", name, ct);
        return stored is null ? null : (stored, UserDocument.Read(stored, logger));
    }

    // Bilinmeyen kullanıcı ve yanlış parola aynı yanıtı alır; log kullanıcı adını içermez.
    private Task RejectLoginAsync(HttpContext context)
    {
        LogLoginFailed(logger, CorrelationMiddleware.GetOrCreate(context));
        return ManagementAuthorization.WriteUnauthenticatedAsync(context);
    }

    private void DeleteInitialPasswordFile()
    {
        var path = AdminBootstrap.PasswordFilePath(options);
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Parola zaten değişti; dosyadaki eski parola artık geçerli değildir.
            LogPasswordFileNotDeleted(logger, path);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Sign-in failed; correlation id {CorrelationId}.")]
    private static partial void LogLoginFailed(ILogger logger, string correlationId);

    [LoggerMessage(Level = LogLevel.Warning, Message = "The initial admin password file {Path} could not be deleted.")]
    private static partial void LogPasswordFileNotDeleted(ILogger logger, string path);
}
