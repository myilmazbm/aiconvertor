using System.Text.Json;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Audit;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.ControlPlane.Access;
using AiConvertor.ControlPlane.Configuration;
using AiConvertor.ControlPlane.Http;
using AiConvertor.ControlPlane.Logs;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace AiConvertor.ControlPlane.Audit;

/// <summary>
/// Audit arama ucu (docs/yonetim-api.md "Audit araması"; FR-11.6): <c>admin</c>. Süzgeçler Storage'ın audit sorgusuna
/// (<see cref="IConfigTransaction.QueryAuditAsync"/>) verilir; satırlar sıra numarası azalan (en yeni önce) döner. Sorgu
/// süre bütçesini aşarsa (<see cref="StoreQueryTimeoutException"/>) 503 ERR-612 döner; <c>Retry-After</c> yoktur (K-036
/// (g) 2026-10-17 eki). Okuma audit yazmaz.
/// </summary>
internal sealed class AuditEndpoints(IConfigStore store)
{
    /// <summary><c>limit</c>'in varsayılanı.</summary>
    internal const int DefaultLimit = 100;

    /// <summary><c>limit</c>'in en büyük değeri (Storage sınırı).</summary>
    internal const int MaxLimit = 1_000;

    /// <summary><c>actor</c>, <c>action</c> ve <c>target</c>'ın en büyük uzunluğu.</summary>
    internal const int MaxTextLength = 256;

    public static void Map(RouteGroupBuilder v1)
    {
        ArgumentNullException.ThrowIfNull(v1);
        v1.MapGet("/audit", context => Resolve(context).SearchAsync(context)).RequireAdmin();
    }

    /// <summary>
    /// Sıra: sorgu parametreleri (422 ERR-602, yol <c>query.&lt;ad&gt;</c>), arama (bütçe aşımında 503 ERR-612); 200
    /// <see cref="AuditList"/>.
    /// </summary>
    internal async Task SearchAsync(HttpContext context)
    {
        var parameters = new SearchParameters(context.Request.Query);
        var before = parameters.Integer("before", 1, long.MaxValue);
        var limit = parameters.Integer("limit", 1, MaxLimit);
        var actor = parameters.Text("actor", MaxTextLength);
        var action = parameters.Text("action", MaxTextLength);
        var target = parameters.Text("target", MaxTextLength);
        var (from, to) = parameters.TimeRange();
        if (parameters.Errors.Count > 0)
        {
            throw new ManagementProblemException(ManagementErrors.ValidationFailed, parameters.Errors);
        }

        var ct = context.RequestAborted;
        IReadOnlyList<AuditRecord> records;
        await using (var read = await store.BeginAsync(StoreAccess.Read, ct))
        {
            try
            {
                records = await read.QueryAuditAsync(
                    new AuditQuery(before, (int?)limit ?? DefaultLimit, actor, action, target, from, to), ct);
            }
            catch (StoreQueryTimeoutException)
            {
                throw new ManagementProblemException(ManagementErrors.SearchTimeout);
            }
        }

        var items = new List<AuditItem>(records.Count);
        foreach (var record in records)
        {
            items.Add(Item(record));
        }

        await ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, null, JsonSerializer.SerializeToUtf8Bytes(
            new AuditList { Items = items }, ManagementJsonContext.Default.AuditList));
    }

    /// <summary>
    /// Saklanan satırın yanıt öğesi. <c>at</c> deponun kanonik metnidir (UTC, mikro saniye); <c>details</c> kanonik JSON
    /// nesnesidir. İkisi de depo tarafından yazılır; okunamıyorsa depo bozuktur ve istisna 500 olur.
    /// </summary>
    internal static AuditItem Item(AuditRecord record)
    {
        if (!SearchParameters.TryParseTime(record.At, out var at))
        {
            throw new InvalidOperationException("The audit record time is not in the canonical format.");
        }

        using var details = JsonDocument.Parse(record.Details);
        return new AuditItem
        {
            Seq = record.Sequence,
            At = at,
            Actor = record.Actor,
            Action = record.Action,
            Target = record.Target,
            Details = details.RootElement.Clone(),
        };
    }

    private static AuditEndpoints Resolve(HttpContext context) => context.RequestServices.GetRequiredService<AuditEndpoints>();
}
