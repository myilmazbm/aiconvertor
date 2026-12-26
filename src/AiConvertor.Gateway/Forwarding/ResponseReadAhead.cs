using System.Buffers;
using System.Net;
using AiConvertor.Gateway.Upstreams;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// Baskı altında yanıt ön okuması (FR-2.7, FR-2.10; M9c planı ONAY-3). Kurallar: docs/snapshot-bicimi.md → "Bulkhead".
/// Yalnız açık kipte çalışır: <c>Gateway:ResponseReadAhead:Enabled</c> <c>true</c> iken (varsayılan kapalı; T-M9c-DZ-03)
/// DI bütçeli dönüştürücü kurar. <see cref="GatewayHttpTransformer"/> bütçeliyse kabul ettiği ve gövdesini kopyalatacağı
/// yanıtta <see cref="TryWrap"/>'i çağırır.
/// Koşullar tutarsa upstream içeriği bu sarmalayıcıyla değiştirilir; sarmalayıcı aynı içerik başlıklarını taşır.
/// <list type="number">
/// <item>Koşullar: istek bulkhead yuvasını tutar; proxy'nin uçuş sayısı (bu istek dahil) ≥ ⌈<c>max_concurrent_requests</c>
/// / 2⌉; <c>Content-Length</c> 1 … <see cref="MaxBodyBytes"/>; yöntem HEAD değil; durum 1xx, 204, 304 değil;
/// yükseltme isteği değil; akış sınıfı yok (SSE ve indirme ön okunmaz; K-042 (j)); istek gövdesi yok ya da bitti
/// (<see cref="RequestBodyEnded"/>; 9cG-2);
/// <see cref="ReadAheadBudget"/>'ten <see cref="CostOf"/> kadar ayırma başarılı. Gövdesi süren istekte (ör. HTTP/2
/// duplex) yanıt akışlıdır ve yuva iletim sonunda bırakılır: upstream gövdeyi almayı sürdürür.</item>
/// <item>YARP'ın ilk okuması: başlıklar <see cref="HttpResponse.StartAsync"/> ile gider; upstream gövdesi
/// <see cref="ChunkBytes"/>'lık havuz parçalarına sonuna dek okunur; upstream içeriği ve bulkhead yuvası bırakılır;
/// sonra istemciye parçalardan yazılır. Upstream okumaları StreamCopier'a dönmeden yapılır; YARP'ın hareketsizlik sınırı
/// okumanın tamamına uygulanır.</item>
/// <item>Ön okumadaki hata okumanın istisnasıdır: YARP onu başlıklar gittikten sonraki akışlı gövde hatası gibi işler.</item>
/// <item>Parçalar havuza, bütçe ve proxy sayacı istek bitince (akışın ya da içeriğin dispose'u; tamamlanma, istemci iptali
/// ya da upstream hatası) tam bir kez döner. İçerik ayrıca yanıtın dispose listesine yazılır.</item>
/// <item>Yuva bırakılınca <c>aiconvertor.gateway.upstream.read_ahead</c> 1 artar (<see cref="GatewayMetrics.ReadAhead"/>;
/// T-M9c-DZ-03). Yarım kalan ön okuma sayılmaz.</item>
/// </list>
/// YARP akışı sırayla okur ve okuma bittikten sonra dispose eder; sınıf eşzamanlı okumayı desteklemez.
/// </summary>
internal sealed class ResponseReadAhead : HttpContent
{
    /// <summary>Ön okunabilen en büyük gövde (bayt; 128 KiB).</summary>
    public const int MaxBodyBytes = 131_072;

    /// <summary>Havuz parçasının boyu (bayt; 16 KiB: büyük nesne yığınına girmez).</summary>
    public const int ChunkBytes = 16_384;

    /// <summary>Akış başına sayılan sabit yük (bayt): YARP'ın kopyalama tamponu ve Kestrel'in çıkış tamponu.</summary>
    public const long FixedOverheadBytes = 131_072;

    private const int NotRead = 0;
    private const int Buffered = 1;
    private const int Failed = 2;

    private readonly HttpContent _upstream;
    private readonly HttpResponse _response;
    private readonly GatewayRequestContext _context;
    private readonly ReadAheadBudget _budget;
    private readonly ProxyUpstreamState _proxy;
    private readonly GatewayMetrics? _metrics;
    private readonly string _proxyId;
    private readonly long _length;
    private readonly byte[]?[] _chunks;
    private readonly ReadAheadStream _stream;
    private int _state = NotRead;
    private long _position;
    private int _released;

    private ResponseReadAhead(HttpContent upstream, HttpResponse response, GatewayRequestContext context,
        ReadAheadBudget budget, ProxyUpstreamState proxy, GatewayMetrics? metrics, string proxyId, long length,
        long reservedBytes)
    {
        _upstream = upstream;
        _response = response;
        _context = context;
        _budget = budget;
        _proxy = proxy;
        _metrics = metrics;
        _proxyId = proxyId;
        _length = length;
        ReservedBytes = reservedBytes;
        _chunks = new byte[ChunkCountOf(length)][];
        _stream = new ReadAheadStream(this);
        foreach (var header in upstream.Headers.NonValidated)
        {
            Headers.TryAddWithoutValidation(header.Key, header.Value);
        }
    }

    /// <summary>Bütçeden ayrılan bayt (<see cref="CostOf"/>).</summary>
    internal long ReservedBytes { get; }

    /// <summary>Yalnız testler: kiralanmış parçaların boyları (bırakılınca boş).</summary>
    internal IEnumerable<int> RentedChunkLengths =>
        _chunks.Where(chunk => chunk is not null).Select(chunk => chunk!.Length).ToArray();

    /// <summary>Uçuş sayısı eşiği: ⌈<paramref name="maxConcurrentRequests"/> / 2⌉; sınır 1 ya da 2 ise 1.</summary>
    internal static int ThresholdOf(int maxConcurrentRequests) =>
        maxConcurrentRequests / 2 + (maxConcurrentRequests & 1);

    /// <summary><paramref name="contentLength"/> baytın parça sayısı.</summary>
    internal static int ChunkCountOf(long contentLength) => (int)((contentLength + ChunkBytes - 1) / ChunkBytes);

    /// <summary>Akışın sayılan maliyeti: parça sayısı × <see cref="ChunkBytes"/> + <see cref="FixedOverheadBytes"/>.</summary>
    internal static long CostOf(long contentLength) =>
        (long)ChunkCountOf(contentLength) * ChunkBytes + FixedOverheadBytes;

    /// <summary>
    /// Koşullar tutarsa <paramref name="response"/>'un içeriğini ön okumalı sarmalayıcıyla değiştirir ve onu döndürür;
    /// tutmazsa null döner ve hiçbir şey değişmez. Uçuş sayısı eşiğin altındaysa ayırma yapmaz. Yuvası erken bırakılan
    /// yanıt <paramref name="metrics"/>'in <see cref="GatewayMetrics.ReadAhead"/> sayacını artırır; null ise sayılmaz.
    /// </summary>
    internal static ResponseReadAhead? TryWrap(HttpContext httpContext, GatewayRequestContext context,
        HttpResponseMessage response, ReadAheadBudget budget, GatewayMetrics? metrics = null)
    {
        // Ucuz koşul önce: olağan yükte (eşiğin altında) iş bir okuma ve karşılaştırmadır.
        if (context.UpstreamSlot is not { } proxy
            || context.Route is not { } route
            || context.StreamClass != ResponseStreamClass.None
            || proxy.InFlight < ThresholdOf(route.Upstream.MaxConcurrentRequests))
        {
            return null;
        }

        var status = (int)response.StatusCode;
        if (status < StatusCodes.Status200OK
            || status is StatusCodes.Status204NoContent or StatusCodes.Status304NotModified
            || HttpMethods.IsHead(httpContext.Request.Method)
            || response.RequestMessage?.Method == HttpMethod.Head
            || httpContext.Features.Get<IHttpUpgradeFeature>()?.IsUpgradableRequest == true
            || response.Content.Headers.ContentLength is not { } length
            || length is < 1 or > MaxBodyBytes
            || !RequestBodyEnded(httpContext, context))
        {
            return null;
        }

        var cost = CostOf(length);
        if (!budget.TryReserve(proxy, cost))
        {
            return null;
        }

        ResponseReadAhead readAhead;
        try
        {
            readAhead = new ResponseReadAhead(response.Content, httpContext.Response, context, budget, proxy, metrics,
                route.ProxyId, length, cost);
        }
        catch
        {
            budget.Return(proxy, cost);
            throw;
        }

        response.Content = readAhead;

        // YARP akışı dispose eder; liste, akışı hiç açılmayan içeriğin de istek bitince bırakılmasını sağlar.
        httpContext.Response.RegisterForDispose(readAhead);
        return readAhead;
    }

    /// <summary>
    /// İstek gövdesi yok ya da bitti (Karar 5, 9cG-2): sunucu gövdesiz isteği bildirdi
    /// (<see cref="IHttpRequestBodyDetectionFeature.CanHaveBody"/> false) ya da <c>Content-Length</c> 0; gövde
    /// tamponlandı (konumlanabilir akış: politika ya da gateway'in ham gövde okuması onu sonuna dek okudu; K-041 (j)); ya
    /// da akışlı gövdenin sonu okundu (<see cref="ReplayGuardStream.Ended"/>). Ayırma yapmaz.
    /// </summary>
    internal static bool RequestBodyEnded(HttpContext httpContext, GatewayRequestContext context)
    {
        if (!UpstreamForwarder.HasBody(httpContext))
        {
            return true;
        }

        var body = httpContext.Request.Body;
        return body.CanSeek || (context.ReplayGuard is { Ended: true } guard && ReferenceEquals(body, guard));
    }

    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
        SerializeToStreamAsync(stream, context, CancellationToken.None);

    protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        await _stream.CopyToAsync(stream, cancellationToken).ConfigureAwait(false);
    }

    protected override bool TryComputeLength(out long length)
    {
        length = _length;
        return true;
    }

    protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult<Stream>(_stream);

    protected override Task<Stream> CreateContentReadStreamAsync(CancellationToken cancellationToken) =>
        Task.FromResult<Stream>(_stream);

    protected override Stream CreateContentReadStream(CancellationToken cancellationToken) => _stream;

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            Release();
        }

        base.Dispose(disposing);
    }

    private ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _released) != 0, this);
        return _state == Buffered
            ? new ValueTask<int>(CopyOut(buffer.Span))
            : ReadAheadAsync(buffer, cancellationToken);
    }

    // Yalnız ön okuma bittikten sonra: zaman uyumlu okuma ağ G/Ç'si beklemez.
    private int ReadBuffered(Span<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _released) != 0, this);
        return _state == Buffered
            ? CopyOut(buffer)
            : throw new NotSupportedException("Synchronous reads are supported only after the read-ahead.");
    }

    private async ValueTask<int> ReadAheadAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        if (_state == Failed)
        {
            throw new IOException("The upstream response body could not be read ahead.");
        }

        // Hata durumu başarıya dek kalır: yarıda kalan ön okuma yinelenmez.
        _state = Failed;

        // Kestrel StartAsync'te başlıkları yalnız çıkışa yazar; boşaltma onları gövde beklenmeden istemciye gönderir.
        await _response.StartAsync(cancellationToken).ConfigureAwait(false);
        await _response.Body.FlushAsync(cancellationToken).ConfigureAwait(false);
        await ReadUpstreamAsync(cancellationToken).ConfigureAwait(false);
        _state = Buffered;

        // Upstream yanıtın son baytını verdi: istemcinin yavaşlığı upstream işi değildir.
        _context.ReleaseUpstreamSlot();
        _metrics?.ReadAhead(_proxyId);
        return CopyOut(buffer.Span);
    }

    private async Task ReadUpstreamAsync(CancellationToken cancellationToken)
    {
        var source = await _upstream.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        await using (source.ConfigureAwait(false))
        {
            long total = 0;
            for (var i = 0; i < _chunks.Length; i++)
            {
                var chunk = _chunks[i] = ArrayPool<byte>.Shared.Rent(ChunkBytes);
                var wanted = (int)Math.Min(ChunkBytes, _length - total);
                var filled = 0;
                while (filled < wanted)
                {
                    var read = await source.ReadAsync(chunk.AsMemory(filled, wanted - filled), cancellationToken)
                        .ConfigureAwait(false);
                    if (read == 0)
                    {
                        throw new IOException("The upstream response ended before its Content-Length.");
                    }

                    filled += read;
                }

                total += filled;
            }

            // Sonu okunur: HTTP/2'de akışın sonu ve son başlıklar (trailer) ancak böyle alınır.
            var probe = ArrayPool<byte>.Shared.Rent(1);
            try
            {
                if (await source.ReadAsync(probe.AsMemory(0, 1), cancellationToken).ConfigureAwait(false) != 0)
                {
                    throw new IOException("The upstream response is longer than its Content-Length.");
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(probe);
            }
        }

        _upstream.Dispose();
    }

    private int CopyOut(Span<byte> destination)
    {
        var count = (int)Math.Min(destination.Length, _length - _position);
        var copied = 0;
        while (copied < count)
        {
            var offset = (int)(_position % ChunkBytes);
            var part = Math.Min(count - copied, ChunkBytes - offset);
            _chunks[(int)(_position / ChunkBytes)].AsSpan(offset, part).CopyTo(destination[copied..]);
            copied += part;
            _position += part;
        }

        return copied;
    }

    // Tam bir kez: parçalar havuza, bütçe ve proxy payı geri döner; upstream içeriği bırakılır. Yuvayı middleware'in
    // son bloğu bırakır.
    private void Release()
    {
        if (Interlocked.Exchange(ref _released, 1) != 0)
        {
            return;
        }

        for (var i = 0; i < _chunks.Length; i++)
        {
            if (_chunks[i] is { } chunk)
            {
                _chunks[i] = null;
                ArrayPool<byte>.Shared.Return(chunk);
            }
        }

        _budget.Return(_proxy, ReservedBytes);
        _upstream.Dispose();
    }

    /// <summary>YARP'ın okuduğu akış; okumaları ve dispose'u sahibine iletir.</summary>
    private sealed class ReadAheadStream(ResponseReadAhead owner) : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            owner.ReadAsync(buffer, cancellationToken);

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            owner.ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(Span<byte> buffer) => owner.ReadBuffered(buffer);

        public override int Read(byte[] buffer, int offset, int count) => owner.ReadBuffered(buffer.AsSpan(offset, count));

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                owner.Release();
            }

            base.Dispose(disposing);
        }
    }
}
