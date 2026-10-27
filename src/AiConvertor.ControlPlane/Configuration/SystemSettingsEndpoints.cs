using System.Collections.ObjectModel;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.Api.Contracts.Problems;
using AiConvertor.ControlPlane.Audit;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Http;
using AiConvertor.Core.Configuration;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Configuration;

/// <summary>Snapshot parçası okuyucusu (<c>SnapshotSerializer.TryDeserialize…</c>).</summary>
internal delegate bool FragmentReader<T>(
    ReadOnlySpan<byte> utf8Json, [NotNullWhen(true)] out T? value, [NotNullWhen(false)] out ConfigError? error)
    where T : class;

/// <summary>Tekil bir sistem ayarı: belge kimliği, audit eylemi, parça okuyucusu, kanonik yazıcı ve doğrulayıcı.</summary>
internal sealed record SystemSetting<T>(
    string Id,
    string Action,
    T Empty,
    FragmentReader<T> Read,
    Func<T, byte[]> Serialize,
    Func<T, IReadOnlyList<ProblemError>> Validate)
    where T : class;

/// <summary>
/// Sistem geneli ayarların uçları (docs/yonetim-api.md "Ortamlar ve sistem ayarları"): hata şablonu sözlüğü (FR-17.5)
/// ve global politika listesi (FR-4.3). Her ikisi tüm ortamların snapshot'ına dağıtımda girer. Ayar hiç yazılmadıysa
/// boş değer ve ETag <c>"0"</c> döner; ilk yazma <c>If-Match: "0"</c> ister.
/// </summary>
internal sealed class SystemSettingsEndpoints(IConfigStore store, ILogger<SystemSettingsEndpoints> logger)
{
    internal const string ErrorMessagesAction = "settings.error_messages";
    internal const string GlobalPoliciesAction = "settings.global_policies";

    internal static SystemSetting<IReadOnlyDictionary<string, ErrorTemplate>> ErrorMessages { get; } = new(
        DocumentKinds.ErrorMessagesId, ErrorMessagesAction, ReadOnlyDictionary<string, ErrorTemplate>.Empty,
        SnapshotSerializer.TryDeserializeErrorTemplates, SnapshotSerializer.SerializeErrorTemplates,
        DraftValidation.ValidateErrorTemplates);

    internal static SystemSetting<IReadOnlyList<PolicyDefinition>> GlobalPolicies { get; } = new(
        DocumentKinds.GlobalPoliciesId, GlobalPoliciesAction, Array.Empty<PolicyDefinition>(),
        SnapshotSerializer.TryDeserializePolicies, SnapshotSerializer.SerializePolicies,
        DraftValidation.ValidateGlobalPolicies);

    public static void Map(RouteGroupBuilder v1)
    {
        ArgumentNullException.ThrowIfNull(v1);
        v1.MapGet("/error-messages", context => Resolve(context).GetAsync(context, ErrorMessages));
        v1.MapPut("/error-messages", context => Resolve(context).PutAsync(context, ErrorMessages));
        v1.MapGet("/global-policies", context => Resolve(context).GetAsync(context, GlobalPolicies));
        v1.MapPut("/global-policies", context => Resolve(context).PutAsync(context, GlobalPolicies));
    }

    internal async Task GetAsync<T>(HttpContext context, SystemSetting<T> setting) where T : class
    {
        var ct = context.RequestAborted;
        StoredDocument? stored;
        await using (var transaction = await store.BeginAsync(StoreAccess.Read, ct))
        {
            stored = await transaction.GetDocumentAsync(DocumentKinds.Settings, "", setting.Id, ct);
        }

        await ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, stored?.Version ?? 0,
            setting.Serialize(Read(stored, setting, logger)));
    }

    internal async Task PutAsync<T>(HttpContext context, SystemSetting<T> setting) where T : class
    {
        var body = await ManagementRequest.ReadBodyAsync(context);

        // Gövde kilitten önce okunup doğrulanır; hatası ön koşul denetiminden sonra bildirilir.
        var problem = Check(body, setting, out var value);
        var canonical = value is null ? [] : setting.Serialize(value);
        var ct = context.RequestAborted;
        long version;
        await using (var transaction = await store.BeginAsync(StoreAccess.Write, ct))
        {
            var stored = await transaction.GetDocumentAsync(DocumentKinds.Settings, "", setting.Id, ct);
            ResourceResponses.EnsureMatch(Evaluate(context.Request, stored?.Version));
            if (problem is not null)
            {
                throw problem;
            }

            var write = new DocumentWrite(DocumentKinds.Settings, "", setting.Id, SnapshotSerializer.CurrentSchemaVersion,
                Encoding.UTF8.GetString(canonical));
            long? written = stored is null
                ? (await transaction.TryInsertDocumentAsync(write, ct) ? 1 : null)
                : await transaction.TryUpdateDocumentAsync(write, stored.Version, ct);
            version = written ?? throw new ManagementProblemException(ManagementErrors.PreconditionFailed);
            await AuditLog.AppendAsync(transaction, context, setting.Action, DocumentKinds.Settings + "/" + setting.Id,
                new Dictionary<string, object?> { ["version"] = version }, ct);
            await transaction.CommitAsync(ct);
        }

        await ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, version, canonical);
    }

    /// <summary>
    /// Ayarın değerini okur; belge yoksa boş değerdir. Sürüm farklıysa ya da içerik okunamıyorsa fırlatır (fail-closed,
    /// istekte 500); mesaj belge içeriğini taşımaz.
    /// </summary>
    internal static T Read<T>(StoredDocument? stored, SystemSetting<T> setting, ILogger logger) where T : class
    {
        ArgumentNullException.ThrowIfNull(setting);
        if (stored is null)
        {
            return setting.Empty;
        }

        DocumentKinds.EnsureSchemaVersion(stored, SnapshotSerializer.CurrentSchemaVersion, logger);
        return setting.Read(Encoding.UTF8.GetBytes(stored.Json), out var value, out _)
            ? value
            : throw new InvalidOperationException("The stored settings document is not valid.");
    }

    /// <summary>
    /// If-Match kararı. Belge varken genel kural geçerlidir. Belge yokken (<paramref name="currentVersion"/> null) yalnız
    /// <c>"0"</c> eşleşir; başlık yoksa 428'dir, <c>*</c> dahil başka her değer 412'dir, çünkü <c>*</c> var olan bir
    /// temsil ister (RFC 9110 §13.1.1).
    /// </summary>
    internal static EntityTagMatch Evaluate(HttpRequest request, long? currentVersion)
    {
        ArgumentNullException.ThrowIfNull(request);
        var match = EntityTag.Evaluate(request, currentVersion ?? 0);
        return match == EntityTagMatch.Missing && currentVersion is null && request.Headers.IfMatch.Count > 0
            ? EntityTagMatch.Mismatch
            : match;
    }

    /// <summary>Gövdeyi okur ve doğrular; sorun yoksa null. Okuma hatası 400 ERR-601, doğrulama hatası 422 ERR-602'dir.</summary>
    internal static ManagementProblemException? Check<T>(ReadOnlySpan<byte> body, SystemSetting<T> setting, out T? value)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(setting);
        if (!setting.Read(body, out value, out var error))
        {
            return ManagementRequest.InvalidJson(error);
        }

        var errors = setting.Validate(value);
        return errors.Count > 0 ? new ManagementProblemException(ManagementErrors.ValidationFailed, errors) : null;
    }

    private static SystemSettingsEndpoints Resolve(HttpContext context) =>
        context.RequestServices.GetRequiredService<SystemSettingsEndpoints>();
}
