using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using AiConvertor.Agent.Channel;
using AiConvertor.Agent.Identity;
using AiConvertor.Core.Sync;

namespace AiConvertor.Agent.Sync;

/// <summary>
/// Ortamın kimlik kümesini çeker (docs/senkron-protokolu.md "Ajan: kimlik kümesi"): <c>GET identity?schema=1</c>
/// (desteklenen en yüksek şema sürümü, <see cref="IdentitySetRules.SchemaVersion"/>; "Şema müzakeresi"), uygulanan
/// nesil varsa <c>If-None-Match: "&lt;nesil&gt;"</c>. 200 yanıtının ETag'i <c>"&lt;pozitif tam sayı&gt;"</c> olmalı ve
/// bildirilen nesilden küçük olmamalıdır; sıkıştırılmış gövde en çok
/// <see cref="SyncProtocol.MaxCompressedIdentitySetBytes"/> bayt okunur, gzip parça parça
/// <see cref="SyncProtocol.MaxIdentitySetBytes"/> ile sınırlı açılır. Yalnız tam ve sınır içi küme
/// <see cref="IdentitySetFetchKind.Set"/> olarak döner.
/// </summary>
internal sealed class IdentitySetFetcher(ControlPlaneChannel channel, TimeProvider timeProvider)
{
    /// <summary>İstek yolu ve sorgusu: Agent'ın desteklediği en yüksek kimlik kümesi şema sürümü bildirilir.</summary>
    internal static readonly string RequestPath =
        SyncProtocol.IdentityPath + "?schema=" + IdentitySetRules.SchemaVersion.ToString(CultureInfo.InvariantCulture);

    /// <summary>Çekme hatası nedeni: ETag yok, nesil değil ya da bildirilen nesilden küçük.</summary>
    internal const string InvalidEtag = "invalid_etag";

    /// <summary>Çekme hatası nedeni: gövde bozuk ya da sonu kesik gzip.</summary>
    internal const string InvalidBody = "invalid_body";

    /// <summary>
    /// Kümeyi çeker. Sınıflandırma: 304 <see cref="IdentitySetFetchKind.NotModified"/>; 404 <c>not_found</c>
    /// <see cref="IdentitySetFetchKind.NotFound"/>; 403 <c>worker_unknown</c> ve 401 <c>client_certificate_expired</c>
    /// <see cref="IdentitySetFetchKind.Stop"/>; sıkıştırılmış ya da açılmış sınır aşımı
    /// <see cref="IdentitySetRejectCodes.TooLarge"/> kodlu <see cref="IdentitySetFetchKind.Rejected"/>; bağlantı hatası,
    /// zaman aşımı ve kesik gövde <see cref="IdentitySetFetchKind.Transport"/>; diğer durum kodları
    /// (<c>server_error</c>), geçersiz ETag (<see cref="InvalidEtag"/>) ve bozuk gzip (<see cref="InvalidBody"/>)
    /// <see cref="IdentitySetFetchKind.Failed"/>. İptal dışında istisna fırlatmaz.
    /// </summary>
    /// <param name="generation">Olayla bildirilen nesil.</param>
    /// <param name="ifNoneMatch">Uygulanan nesil; null ise koşulsuz çekilir.</param>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal async Task<IdentitySetFetch> FetchAsync(long generation, long? ifNoneMatch, CancellationToken cancellationToken)
    {
        using var timeout = new CancellationTokenSource(ControlPlaneChannel.RequestTimeout, timeProvider);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
        long tagged;
        ReadOnlyMemory<byte>? body;
        try
        {
            var condition = ifNoneMatch is { } applied
                ? new EntityTagHeaderValue("\"" + applied.ToString(CultureInfo.InvariantCulture) + "\"")
                : null;
            using var response = await channel.GetAsync(RequestPath, HttpVersionPolicy.RequestVersionOrLower,
                ndjson: false, linked.Token, condition).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.NotModified)
            {
                return new IdentitySetFetch(IdentitySetFetchKind.NotModified);
            }

            if (response.StatusCode != HttpStatusCode.OK)
            {
                var code = await ControlPlaneChannel.ReadErrorCodeAsync(response, linked.Token).ConfigureAwait(false);
                return Classify((int)response.StatusCode, code);
            }

            // Geçersiz ETag'de gövde indirilmez.
            if (ParseEntityTag(response.Headers.ETag) is not { } etag || etag < generation)
            {
                return IdentitySetFetch.Failed(InvalidEtag);
            }

            tagged = etag;
            body = await ControlPlaneChannel.ReadBodyAsync(
                response, (int)SyncProtocol.MaxCompressedIdentitySetBytes, linked.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ControlPlaneChannel.IsTransport(ex, cancellationToken))
        {
            return new IdentitySetFetch(IdentitySetFetchKind.Transport);
        }

        if (body is not { } compressed)
        {
            return IdentitySetFetch.Rejected(tagged, IdentitySetRejectCodes.TooLarge);
        }

        return SnapshotFetcher.Decompress(compressed, SyncProtocol.MaxIdentitySetBytes, out var json) switch
        {
            DecompressResult.Ok => new IdentitySetFetch(IdentitySetFetchKind.Set, tagged, compressed, json),
            DecompressResult.TooLarge => IdentitySetFetch.Rejected(tagged, IdentitySetRejectCodes.TooLarge),
            _ => IdentitySetFetch.Failed(InvalidBody),
        };
    }

    /// <summary>
    /// Güçlü ETag'in nesli: <c>"&lt;pozitif ondalık tam sayı&gt;"</c>; zayıf, boş, işaretli ya da sayı olmayan etiket
    /// null'dır.
    /// </summary>
    internal static long? ParseEntityTag(EntityTagHeaderValue? etag)
    {
        if (etag is not { IsWeak: false, Tag: { Length: > 2 } tag } || tag[0] != '"' || tag[^1] != '"')
        {
            return null;
        }

        return long.TryParse(tag.AsSpan(1, tag.Length - 2), NumberStyles.None, CultureInfo.InvariantCulture, out var value)
               && value > 0
            ? value
            : null;
    }

    private static IdentitySetFetch Classify(int status, string code)
    {
        if (SyncClient.StopFor(status, code) is { } stop)
        {
            return new IdentitySetFetch(IdentitySetFetchKind.Stop, Stop: stop);
        }

        return (status, code) switch
        {
            (404, SyncErrorCodes.NotFound) => new IdentitySetFetch(IdentitySetFetchKind.NotFound),
            _ => IdentitySetFetch.Failed(ControlPlaneChannel.ServerError),
        };
    }
}

/// <summary>Kimlik kümesi çekiminin sonucu.</summary>
internal enum IdentitySetFetchKind
{
    /// <summary>Tam ve sınır içi küme: ETag nesli, gzip baytları ve açılmış JSON.</summary>
    Set,

    /// <summary>304: küme uygulanan nesille aynıdır.</summary>
    NotModified,

    /// <summary>404 <c>not_found</c>: ortamın kümesi yok.</summary>
    NotFound,

    /// <summary>Ret: sınır aşımı (<see cref="IdentitySetRejectCodes.TooLarge"/>).</summary>
    Rejected,

    /// <summary>Çekme hatası: akış sürer, nesil geri çekilmeyle yeniden denenir.</summary>
    Failed,

    /// <summary>Taşıma hatası: döngü biter ve geri çekilmeyle yeniden bağlanır.</summary>
    Transport,

    /// <summary>Kimlik yanıtı: 403 <c>worker_unknown</c> ya da 401 <c>client_certificate_expired</c>.</summary>
    Stop,
}

/// <summary>
/// Çekimin sonucu: <see cref="IdentitySetFetchKind.Set"/>'te ETag nesli, gzip baytları ve açılmış JSON;
/// <see cref="IdentitySetFetchKind.Rejected"/>'ta ETag nesli ve ret kodu; <see cref="IdentitySetFetchKind.Failed"/>'ta
/// neden kodu; durmada <see cref="Stop"/> doludur.
/// </summary>
internal readonly record struct IdentitySetFetch(
    IdentitySetFetchKind Kind, long Generation = 0, ReadOnlyMemory<byte> Compressed = default,
    ReadOnlyMemory<byte> Json = default, string? Code = null, RenewalStop? Stop = null)
{
    internal static IdentitySetFetch Rejected(long generation, string code) =>
        new(IdentitySetFetchKind.Rejected, generation, Code: code);

    internal static IdentitySetFetch Failed(string reason) => new(IdentitySetFetchKind.Failed, Code: reason);
}
