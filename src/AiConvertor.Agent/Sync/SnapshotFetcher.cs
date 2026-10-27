using System.Buffers.Binary;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Runtime.InteropServices;
using AiConvertor.Agent.Channel;
using AiConvertor.Agent.Identity;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Sync;

namespace AiConvertor.Agent.Sync;

/// <summary>
/// Bildirilen revizyonun içeriğini çeker ve doğrular (docs/senkron-protokolu.md "Ajan: senkron döngüsü"):
/// <c>GET snapshot?rev=R</c>, sıkıştırılmış gövde en çok <see cref="SyncProtocol.MaxCompressedSnapshotBytes"/> bayt,
/// açılmış içerik parça parça <see cref="SnapshotSerializer.MaxSnapshotBytes"/> ile sınırlı, ardından katı okuma ve
/// revizyon ile ortam denetimi. Yalnız tam ve doğrulanmış içerik <see cref="SnapshotFetchKind.Snapshot"/> olarak döner;
/// yarım ya da doğrulanmamış içerik etkinleştiriciye hiç ulaşmaz.
/// </summary>
internal sealed class SnapshotFetcher(ControlPlaneChannel channel, TimeProvider timeProvider)
{
    private const int CopyBufferSize = 81_920;

    // gzip son eki: CRC32 ve ISIZE, 4'er bayt.
    private const int GzipTrailerBytes = 8;

    /// <summary>
    /// Revizyonu çeker. Sınıflandırma: 404 <c>revision_not_found</c> <see cref="SnapshotFetchKind.NotFound"/>; 409
    /// <c>schema_version_unsupported</c>, açılmış boyut aşımı, ayrıştırma hatası ve revizyon ya da ortam uyuşmazlığı
    /// <see cref="SnapshotFetchKind.Rejected"/>; bağlantı hatası, zaman aşımı, kesik gövde, bozuk gzip ve sıkıştırılmış
    /// sınır aşımı <c>transport</c>, diğer 200 dışı yanıtlar <c>server_error</c> kodlu
    /// <see cref="SnapshotFetchKind.Failed"/>; 403 <c>worker_unknown</c> ve 401 <c>client_certificate_expired</c>
    /// <see cref="SnapshotFetchKind.Stop"/>. İptal dışında istisna fırlatmaz.
    /// </summary>
    /// <param name="revision">Olayla bildirilen revizyon.</param>
    /// <param name="environment">Kimliğin ortamı.</param>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal async Task<SnapshotFetch> FetchAsync(long revision, string environment, CancellationToken cancellationToken)
    {
        using var timeout = new CancellationTokenSource(ControlPlaneChannel.RequestTimeout, timeProvider);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
        ReadOnlyMemory<byte>? body;
        try
        {
            var path = SyncProtocol.SnapshotPath + "?rev=" + revision.ToString(CultureInfo.InvariantCulture);
            using var response = await channel.GetAsync(
                path, HttpVersionPolicy.RequestVersionOrLower, ndjson: false, linked.Token).ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                var code = await ControlPlaneChannel.ReadErrorCodeAsync(response, linked.Token).ConfigureAwait(false);
                return Classify((int)response.StatusCode, code);
            }

            body = await ControlPlaneChannel.ReadBodyAsync(
                response, (int)SyncProtocol.MaxCompressedSnapshotBytes, linked.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ControlPlaneChannel.IsTransport(ex, cancellationToken))
        {
            return SnapshotFetch.Failed(ControlPlaneChannel.Transport);
        }

        // Sıkıştırılmış sınırı aşan gövde tamamı okunmadan bırakıldı: içerik değerlendirilmez, yeniden denenir.
        return body is { } compressed
            ? Decode(compressed, revision, environment)
            : SnapshotFetch.Failed(ControlPlaneChannel.Transport);
    }

    /// <summary>
    /// Sıkıştırılmış içeriği açar ve doğrular: bozuk gzip <c>transport</c>'tur (yeniden denenir); açılmış boyut aşımı
    /// <see cref="ConfigErrorCodes.SnapshotTooLarge"/>, ayrıştırma hatası ilk hatanın kodu, revizyonu ya da ortamı
    /// uymayan snapshot <see cref="SyncRejectCodes.SnapshotMismatch"/> ile reddedilir.
    /// </summary>
    internal static SnapshotFetch Decode(ReadOnlyMemory<byte> compressed, long revision, string environment)
    {
        switch (Decompress(compressed, out var json))
        {
            case DecompressResult.Corrupt:
                return SnapshotFetch.Failed(ControlPlaneChannel.Transport);
            case DecompressResult.TooLarge:
                return SnapshotFetch.Rejected(ConfigErrorCodes.SnapshotTooLarge);
        }

        if (!SnapshotSerializer.TryDeserialize(json.Span, out var snapshot, out var error))
        {
            return SnapshotFetch.Rejected(error.Code);
        }

        return snapshot.Revision == revision
               && string.Equals(snapshot.Environment.Name, environment, StringComparison.Ordinal)
            ? new SnapshotFetch(SnapshotFetchKind.Snapshot, snapshot, compressed, null, null)
            : SnapshotFetch.Rejected(SyncRejectCodes.SnapshotMismatch);
    }

    /// <summary>
    /// gzip'i açar; açılmış içerik parça parça <see cref="SnapshotSerializer.MaxSnapshotBytes"/> ile sınırlanır
    /// (sıkıştırma bombası belleği tüketmez). Bozuk ya da sonu kesik gzip <see cref="DecompressResult.Corrupt"/>'tur.
    /// </summary>
    internal static DecompressResult Decompress(ReadOnlyMemory<byte> compressed, out ReadOnlyMemory<byte> json) =>
        Decompress(compressed, SnapshotSerializer.MaxSnapshotBytes, out json);

    /// <summary>
    /// gzip'i açar; açılmış içerik parça parça <paramref name="maxBytes"/> ile sınırlanır. Kurallar diğer aşırı
    /// yüklemeyle aynıdır; kimlik kümesi <see cref="SyncProtocol.MaxIdentitySetBytes"/> verir.
    /// </summary>
    internal static DecompressResult Decompress(ReadOnlyMemory<byte> compressed, int maxBytes, out ReadOnlyMemory<byte> json)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBytes);
        json = default;
        using var output = new MemoryStream();
        try
        {
            using var input = MemoryMarshal.TryGetArray(compressed, out var segment)
                ? new MemoryStream(segment.Array!, segment.Offset, segment.Count, writable: false)
                : new MemoryStream(compressed.ToArray(), writable: false);
            using var gzip = new GZipStream(input, CompressionMode.Decompress);
            var buffer = new byte[CopyBufferSize];
            int read;
            while ((read = gzip.Read(buffer)) > 0)
            {
                if (output.Length + read > maxBytes)
                {
                    return DecompressResult.TooLarge;
                }

                output.Write(buffer, 0, read);
            }
        }
        catch (InvalidDataException)
        {
            return DecompressResult.Corrupt;
        }

        // GZipStream sonu kesik akışı hata saymaz, eldeki çıktıyı sessizce bırakır; CRC yalnız son ek varsa denetlenir.
        // CP tek üyeli gzip gönderir; son 4 bayt açılmış boyuttur (ISIZE, mod 2^32). Uyuşmazlık kesik akıştır.
        var span = compressed.Span;
        if (span.Length < GzipTrailerBytes
            || BinaryPrimitives.ReadUInt32LittleEndian(span[^sizeof(uint)..]) != (uint)output.Length)
        {
            return DecompressResult.Corrupt;
        }

        json = output.GetBuffer().AsMemory(0, (int)output.Length);
        return DecompressResult.Ok;
    }

    private static SnapshotFetch Classify(int status, string code)
    {
        if (SyncClient.StopFor(status, code) is { } stop)
        {
            return new SnapshotFetch(SnapshotFetchKind.Stop, null, default, null, stop);
        }

        return (status, code) switch
        {
            // Yarış: R'nin yerini R+1 almıştır; sonraki olay beklenir.
            (404, SyncErrorCodes.RevisionNotFound) => new SnapshotFetch(SnapshotFetchKind.NotFound, null, default, null, null),
            (409, SyncErrorCodes.SchemaVersionUnsupported) => SnapshotFetch.Rejected(SyncErrorCodes.SchemaVersionUnsupported),
            _ => SnapshotFetch.Failed(ControlPlaneChannel.ServerError),
        };
    }
}

/// <summary>Snapshot çekiminin sonucu.</summary>
internal enum SnapshotFetchKind
{
    /// <summary>Tam ve doğrulanmış içerik.</summary>
    Snapshot,

    /// <summary>404 <c>revision_not_found</c>: revizyon artık etkin değil; sonraki olay beklenir.</summary>
    NotFound,

    /// <summary>Ret: rapora girer, aynı revizyon yeni bir revizyon gelene dek yeniden çekilmez.</summary>
    Rejected,

    /// <summary>Taşıma hatası: etkinleştirme yapılmaz, rapora girmez, geri çekilmeyle yeniden denenir.</summary>
    Failed,

    /// <summary>Kimlik yanıtı: 403 <c>worker_unknown</c> ya da 401 <c>client_certificate_expired</c>.</summary>
    Stop,
}

/// <summary>gzip açmanın sonucu.</summary>
internal enum DecompressResult
{
    Ok,
    Corrupt,
    TooLarge,
}

/// <summary>
/// Çekimin sonucu: <see cref="SnapshotFetchKind.Snapshot"/>'ta snapshot ve sıkıştırılmış baytları; ret ve hatada
/// <see cref="Code"/> (ret kodu ya da <c>transport</c>/<c>server_error</c>); durmada <see cref="Stop"/> doludur.
/// </summary>
internal readonly record struct SnapshotFetch(
    SnapshotFetchKind Kind, ConfigSnapshot? Snapshot, ReadOnlyMemory<byte> Compressed, string? Code, RenewalStop? Stop)
{
    internal static SnapshotFetch Rejected(string code) => new(SnapshotFetchKind.Rejected, null, default, code, null);

    internal static SnapshotFetch Failed(string reason) => new(SnapshotFetchKind.Failed, null, default, reason, null);
}
