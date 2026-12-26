using System.Buffers;
using System.IO.Compression;
using AiConvertor.Core.Errors;
using AiConvertor.Gateway.Forwarding;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Primitives;

namespace AiConvertor.Gateway.Policies;

/// <summary>Tamponlama sonucu: politikalara verilecek açılmış gövde ya da isteği sonlandıracak hata.</summary>
/// <param name="Body">Açılmış gövde; yalnız istek süresince geçerlidir. Hata varsa boştur.</param>
/// <param name="Error">ERR-103, ERR-104 ya da ERR-105; başarıda null.</param>
internal readonly record struct RequestBodyResult(ReadOnlyMemory<byte> Body, ErrorDefinition? Error);

/// <summary>
/// İstek gövdesini sınırlı bir tampona okur (FR-2.10; docs/politikalar.md "Gövde erişimi"). <c>Request.Body</c> okunan
/// özgün baytlarla değiştirilir ve başlıklar değişmez; backend özgün gövdeyi alır. Gövde okuyan politikalar için
/// <see cref="ReadAsync"/> gövdeyi gerekirse açar; yönlendirmede gövdeyi koruyan rotada politika okumadıysa
/// <see cref="ReadRawAsync"/> onu yalnız ham okur (K-041 (j)).
/// </summary>
/// <remarks>
/// Tamponlar havuzdandır ve istek bitince döner. Tek istisna, <see cref="GatewayRequestContext.KeepsRawBody"/> açıkken
/// saklanan ham tampondur: geç biten bir gönderim onu yanıttan sonra da okuyabilir, bu yüzden çöp toplayıcıya kalır.
/// </remarks>
internal static class RequestBodyBuffer
{
    public const int MaxBytes = 10 * 1024 * 1024;
    public const int MaxCompressionRatio = 100;
    public const int InitialBufferSize = 16 * 1024;

    private enum Coding
    {
        Identity,
        Gzip,
        Deflate,
        Brotli,
    }

    /// <summary>
    /// Gövdeyi okur ve açar. Tamponlar istek bitince (<c>Response.RegisterForDispose</c>) havuza döner; hata yolunda
    /// hemen döner. İsteğin bağlamında <see cref="GatewayRequestContext.KeepsRawBody"/> açıksa ham gövde
    /// <see cref="GatewayRequestContext.RawBody"/>'ye de yazılır. İstemci iptali
    /// <see cref="OperationCanceledException"/> olarak taşınır.
    /// </summary>
    public static ValueTask<RequestBodyResult> ReadAsync(HttpContext httpContext, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        var request = httpContext.Request;
        if (request.ContentLength > MaxBytes)
        {
            return ValueTask.FromResult(new RequestBodyResult(default, GatewayErrors.RequestBodyTooLarge));
        }

        // Başlık denetimi okumadan önce yapılır: açılamayacak gövde boşuna okunmaz.
        if (ParseCoding(request.Headers.ContentEncoding) is not { } coding)
        {
            return ValueTask.FromResult(new RequestBodyResult(default, GatewayErrors.UnsupportedContentEncoding));
        }

        var context = httpContext.Features.Get<GatewayRequestContext>();
        return ReadCoreAsync(httpContext, coding, context is { KeepsRawBody: true } ? context : null,
            cancellationToken);
    }

    /// <summary>
    /// Gövdeyi yalnız ham okur ve <see cref="GatewayRequestContext.RawBody"/>'ye yazar; gövdesiz istekte değer boştur.
    /// <c>Content-Encoding</c> yorumlanmaz: gövdeyi açacak kimse yoktur ve backend onu olduğu gibi alır.
    /// <c>Request.Body</c> her durumda konumlanabilir bir akışla değişir; böylece gövde akışlı sayılmaz ve deadline
    /// iletim başlayınca kapanmaz. İptal <see cref="ReadAsync"/>'teki gibi taşınır.
    /// </summary>
    /// <returns>ERR-103 ya da ERR-104; başarıda null.</returns>
    public static async ValueTask<ErrorDefinition?> ReadRawAsync(HttpContext httpContext,
        GatewayRequestContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        ArgumentNullException.ThrowIfNull(context);
        if (httpContext.Request.ContentLength > MaxBytes)
        {
            return GatewayErrors.RequestBodyTooLarge;
        }

        var result = await ReadCoreAsync(httpContext, Coding.Identity, context, cancellationToken)
            .ConfigureAwait(false);
        return result.Error;
    }

    // rawKeeper doluysa ham gövde ona yazılır ve ham tampon havuza dönmez.
    private static async ValueTask<RequestBodyResult> ReadCoreAsync(HttpContext httpContext, Coding coding,
        GatewayRequestContext? rawKeeper, CancellationToken cancellationToken)
    {
        var request = httpContext.Request;
        var contentLength = request.ContentLength;
        if (contentLength == 0 || httpContext.Features.Get<IHttpRequestBodyDetectionFeature>() is { CanHaveBody: false })
        {
            KeepEmpty(request, rawKeeper);
            return default;
        }

        var lease = new BufferLease();
        var registered = false;
        try
        {
            // Tampon Content-Length'e göre baştan büyük kiralanmaz, gelen veriyle büyür. Aksi hâlde gövdeyi yavaş
            // damlatan istemci, bağlantı başına 16 MiB'ı (havuz 10 MiB'ı ikinin kuvvetine yuvarlar) ucuza tutabilirdi.
            // Küçük gövdede fazladan bir bayt, akışın sonunu büyütmeden görmeye yeter.
            var (raw, rawLength) = await ReadPooledAsync(request.Body,
                (int)Math.Min((contentLength ?? MaxBytes) + 1, InitialBufferSize), MaxBytes, cancellationToken)
                .ConfigureAwait(false);
            lease.Raw = raw;
            if (rawLength > MaxBytes)
            {
                return new RequestBodyResult(default, GatewayErrors.RequestBodyTooLarge);
            }

            if (rawLength == 0)
            {
                KeepEmpty(request, rawKeeper);
                return default;
            }

            var result = new RequestBodyResult(raw.AsMemory(0, rawLength), null);
            if (coding != Coding.Identity)
            {
                result = await DecodeAsync(coding, raw, rawLength, lease, cancellationToken).ConfigureAwait(false);
                if (result.Error is not null)
                {
                    return result;
                }
            }

            request.Body = new MemoryStream(raw, 0, rawLength, writable: false);
            if (rawKeeper is not null)
            {
                rawKeeper.RawBody = raw.AsMemory(0, rawLength);
                lease.Raw = null;
            }

            httpContext.Response.RegisterForDispose(lease);
            registered = true;
            return result;
        }
        catch (BadHttpRequestException ex)
        {
            return new RequestBodyResult(default, ex.StatusCode == StatusCodes.Status413PayloadTooLarge
                ? GatewayErrors.RequestBodyTooLarge
                : GatewayErrors.BadRequest);
        }
        catch (IOException ex) when (httpContext.RequestAborted.IsCancellationRequested)
        {
            // Kopan istemcinin okuma hatası iptaldir; gateway hatası olarak loglanmaz.
            throw new OperationCanceledException("The client aborted the request.", ex, httpContext.RequestAborted);
        }
        finally
        {
            if (!registered)
            {
                lease.Dispose();
            }
        }
    }

    // 0 baytlık parçalı gövde de akışlı sayılmasın diye okunmuş akışın yerine konumlanabilir boş akış konur.
    private static void KeepEmpty(HttpRequest request, GatewayRequestContext? rawKeeper)
    {
        if (rawKeeper is not null)
        {
            rawKeeper.RawBody = ReadOnlyMemory<byte>.Empty;
            request.Body = Stream.Null;
        }
    }

    // Tek değer ve bilinen kodlama; liste, birden çok başlık satırı ya da bilinmeyen kodlama null (ERR-105).
    private static Coding? ParseCoding(StringValues values)
    {
        if (values.Count == 0)
        {
            return Coding.Identity;
        }

        if (values.Count > 1)
        {
            return null;
        }

        var value = (values[0] ?? "").AsSpan().Trim(" \t");
        return value.IsEmpty || value.Equals("identity", StringComparison.OrdinalIgnoreCase) ? Coding.Identity
            : value.Equals("gzip", StringComparison.OrdinalIgnoreCase) ? Coding.Gzip
            : value.Equals("deflate", StringComparison.OrdinalIgnoreCase) ? Coding.Deflate
            : value.Equals("br", StringComparison.OrdinalIgnoreCase) ? Coding.Brotli
            : null;
    }

    // Sıkıştırma bombası: açma, boyut ya da oran sınırı aşıldığı an durur. Açılmış tampon kiraya eklenir.
    private static async ValueTask<RequestBodyResult> DecodeAsync(Coding coding, byte[] raw, int rawLength,
        BufferLease lease, CancellationToken cancellationToken)
    {
        var limit = (int)Math.Min(MaxBytes, (long)MaxCompressionRatio * rawLength);
        try
        {
            using var decoder = CreateDecoder(coding, new MemoryStream(raw, 0, rawLength, writable: false));
            var (decoded, length) = await ReadPooledAsync(decoder, Math.Min(InitialBufferSize, limit + 1), limit,
                cancellationToken).ConfigureAwait(false);
            lease.Decoded = decoded;
            return length > limit
                ? new RequestBodyResult(default, GatewayErrors.RequestBodyTooLarge)
                : new RequestBodyResult(decoded.AsMemory(0, length), null);
        }
        catch (Exception ex) when (ex is InvalidDataException or InvalidOperationException)
        {
            // Bozuk veri: gzip ve zlib InvalidDataException, BrotliStream InvalidOperationException fırlatır.
            return new RequestBodyResult(default, GatewayErrors.BadRequest);
        }
    }

    // HTTP'nin "deflate"i zlib biçimidir (RFC 9110 §8.4.1.2).
    private static Stream CreateDecoder(Coding coding, Stream source) => coding switch
    {
        Coding.Gzip => new GZipStream(source, CompressionMode.Decompress),
        Coding.Deflate => new ZLibStream(source, CompressionMode.Decompress),
        _ => new BrotliStream(source, CompressionMode.Decompress),
    };

    /// <summary>
    /// Akışı havuzdan kiralanan tampona en çok <paramref name="limit"/> + 1 bayt okur; dönen uzunluk sınırı aşıyorsa
    /// akış sınırdan uzundur. Tampon dolunca iki katına büyür. Dönen dizi çağıranındır; istisnada iade edilir.
    /// </summary>
    private static async ValueTask<(byte[] Buffer, int Length)> ReadPooledAsync(Stream source, int initialSize,
        int limit, CancellationToken cancellationToken)
    {
        var pool = ArrayPool<byte>.Shared;
        var buffer = pool.Rent(initialSize);
        var length = 0;
        try
        {
            while (length <= limit)
            {
                if (length == buffer.Length)
                {
                    var larger = pool.Rent((int)Math.Min(2L * buffer.Length, limit + 1L));
                    buffer.AsSpan(0, length).CopyTo(larger);
                    pool.Return(buffer);
                    buffer = larger;
                }

                var read = await source
                    .ReadAsync(buffer.AsMemory(length, Math.Min(buffer.Length, limit + 1) - length), cancellationToken)
                    .ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                length += read;
            }

            return (buffer, length);
        }
        catch
        {
            pool.Return(buffer);
            throw;
        }
    }

    /// <summary>İsteğin kiraladığı tamponlar; istek bitince havuza döner. İkinci çağrı etkisizdir.</summary>
    private sealed class BufferLease : IDisposable
    {
        public byte[]? Raw { get; set; }

        public byte[]? Decoded { get; set; }

        public void Dispose()
        {
            // Tamponlar temizlenmeden döner; havuz kullanıcısı yalnız kendi yazdığı aralığı okur (Kestrel havuzu gibi).
            if (Raw is { } raw)
            {
                Raw = null;
                ArrayPool<byte>.Shared.Return(raw);
            }

            if (Decoded is { } decoded)
            {
                Decoded = null;
                ArrayPool<byte>.Shared.Return(decoded);
            }
        }
    }
}
