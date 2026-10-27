using System.Buffers;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.ControlPlane.Audit;

/// <summary>
/// Değişikliğin audit satırı (FR-11.6). Satır yalnız değişikliği yapan yazma işleminde eklenir; ayrı işlem açılmaz,
/// böylece geri alınan değişiklikle birlikte audit de geri alınır. details'e secret değer, parola ya da token yazılmaz.
/// </summary>
internal static class AuditLog
{
    /// <summary>Çağıranın audit kimliğini taşıyan talep (ör. <c>user:admin</c>, <c>token:&lt;id&gt;</c>).</summary>
    internal const string ActorClaimType = "aic:actor";

    internal const string AnonymousActor = "anonymous";
    internal const string SystemActor = "system";

    /// <summary>
    /// Satırı <paramref name="transaction"/>'a ekler ve sıra numarasını döndürür. actor <c>aic:actor</c> talebidir;
    /// talep yoksa <c>anonymous</c>, bağlam yoksa (başlatıcı) <c>system</c>'dır. details kanonik JSON nesnesi olarak
    /// yazılır; yoksa <c>{}</c>.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// details'te dize, dize listesi, tam sayı, bool ya da null dışında bir değer var.
    /// </exception>
    /// <remarks>
    /// Öncelik, <c>null</c> bağlamla yapılan çağrıları (başlatıcılar) bu aşırı yüklemeye bağlar; aksi halde aktörlü
    /// aşırı yüklemeyle belirsiz olurdu.
    /// </remarks>
    [OverloadResolutionPriority(1)]
    public static Task<long> AppendAsync(IConfigTransaction transaction, HttpContext? context, string action, string target,
        IReadOnlyDictionary<string, object?>? details, CancellationToken ct)
    {
        var actor = context is null
            ? SystemActor
            : context.User.FindFirst(ActorClaimType)?.Value ?? AnonymousActor;
        return AppendAsync(transaction, actor, action, target, details, ct);
    }

    /// <summary>
    /// Satırı verilen aktörle <paramref name="transaction"/>'a ekler ve sıra numarasını döndürür. HTTP bağlamı olmayan
    /// çağıranlar içindir (ör. iç protokolde <c>enrollment_token:&lt;id&gt;</c>, <c>worker:&lt;id&gt;</c>). details kanonik
    /// JSON nesnesi olarak yazılır; yoksa <c>{}</c>.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// actor ya da action boş, ya da details'te dize, dize listesi, tam sayı, bool ya da null dışında bir değer var.
    /// </exception>
    public static Task<long> AppendAsync(IConfigTransaction transaction, string actor, string action, string target,
        IReadOnlyDictionary<string, object?>? details, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(transaction);
        ArgumentException.ThrowIfNullOrEmpty(actor);
        ArgumentException.ThrowIfNullOrEmpty(action);
        ArgumentNullException.ThrowIfNull(target);
        return transaction.AppendAuditAsync(new AuditEntry(actor, action, target, CanonicalDetails(details)), ct);
    }

    /// <summary>
    /// Anahtarları ordinal sıralı, girintisiz JSON nesnesi; değerler dize, tam sayı, bool, null ya da dize listesidir
    /// (JSON dizisi, liste sırasıyla).
    /// </summary>
    internal static string CanonicalDetails(IReadOnlyDictionary<string, object?>? details)
    {
        if (details is null || details.Count == 0)
        {
            return "{}";
        }

        var keys = details.Keys.ToArray();
        Array.Sort(keys, StringComparer.Ordinal);
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            foreach (var key in keys)
            {
                writer.WritePropertyName(key);
                if (!TryWriteValue(writer, details[key]))
                {
                    // Tip adı ya da değer mesaja yazılmaz; değer secret olabilir.
                    throw new ArgumentException(
                        "Audit details values must be strings, string lists, integers, booleans or null.",
                        nameof(details));
                }
            }

            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    private static bool TryWriteValue(Utf8JsonWriter writer, object? value)
    {
        switch (value)
        {
            case null:
                writer.WriteNullValue();
                return true;
            case string text:
                writer.WriteStringValue(text);
                return true;
            case IReadOnlyList<string> items:
                writer.WriteStartArray();
                foreach (var item in items)
                {
                    writer.WriteStringValue(item);
                }

                writer.WriteEndArray();
                return true;
            case bool flag:
                writer.WriteBooleanValue(flag);
                return true;
            case sbyte or short or int or long:
                writer.WriteNumberValue(Convert.ToInt64(value, CultureInfo.InvariantCulture));
                return true;
            case byte or ushort or uint or ulong:
                writer.WriteNumberValue(Convert.ToUInt64(value, CultureInfo.InvariantCulture));
                return true;
            default:
                return false;
        }
    }
}
