using System.Buffers;
using System.Net;
using System.Runtime.CompilerServices;
using AiConvertor.Core.Outbound;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// İstek gövdesini hedefe bekletmeden ileten iç handler (K-018, T-M11b-17). İstemci iki yükleme biçimiyle sağlıklı hedefi
/// suçlatamasın diye gövdeyi sarar:
/// <list type="bullet">
/// <item>Her parça hemen gönderilir. HTTP istemcisi gövdeyi HTTP/1.1'de 4 KiB, HTTP/2'de 32 KiB dolana dek bekletir ve
/// hedef yavaş gövdeyi gelmiyor sanıp keserdi.</item>
/// <item>Hedefin yanıtı tamamlayıp bıraktığı HTTP/2 akışı <c>END_STREAM</c> ile kapanır. HTTP istemcisi akışı açık
/// bırakır; hedefin izlediği akışlar dolunca hedef yeni istekleri reddederdi. Gövdeyi Gateway'in yanıtı okumadan bırakması
/// kestiyse akış sıfırlanır: yarım gövde hedefe tamamlanmış görünmez.</item>
/// </list>
/// Gövdesiz istek değişmez. YARP içeriğin dönüştürücüde değişmesine izin vermez; yer bu yüzden handler'dır.
/// </summary>
internal sealed class RequestBodyHandler(HttpMessageHandler inner) : DelegatingHandler(inner)
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        // YARP gövdesiz istekte de içerik başlığı varsa 0 uzunluklu içerik kurar. O sarılsaydı uzunluğu bilinmezdi ve
        // HTTP/1.1 hedefe Transfer-Encoding: chunked giderdi.
        if (request.Content is { } content && content.Headers.ContentLength is not 0)
        {
            request.Content = new RequestBodyContent(content, request.Version.Major == 2, cancellationToken);
        }

        return base.SendAsync(request, cancellationToken);
    }

    private sealed class RequestBodyContent : HttpContent, IResponseDiscardObserver
    {
        // Tek kapama yazımının boyu. Yazım bildirilen uzunluğu aşmalıdır; bu yüzden HTTP/2'de bundan küçük olmayan uzunluk
        // bildirilmez ve gövde uzunluksuz gider.
        private const int ClosingWriteBytes = int.MaxValue;

        private readonly HttpContent _inner;
        private readonly bool _http2;
        private readonly CancellationToken _requestToken;
        private readonly long? _contentLength;

        // Yanıtı bırakan thread belirteci okur ve işareti yazar; gövdeyi yazan thread başkadır. Belirteç serileştirme
        // başlayana dek boştur ve boşken iptal edilmemiş görünür.
        private CancellationToken _bodyToken;
        private volatile bool _discarding;

        internal RequestBodyContent(HttpContent inner, bool http2, CancellationToken requestToken)
        {
            _inner = inner;
            _http2 = http2;
            _requestToken = requestToken;
            _contentLength = inner.Headers.ContentLength;
            var dropsLength = http2 && _contentLength >= ClosingWriteBytes;
            if (dropsLength)
            {
                _contentLength = null;
            }

            // Değerler ayrıştırılmadan ve tek tek kopyalanır: çok satırlı, boş ve ASCII dışı değer aynı kalır.
            foreach (var (name, values) in inner.Headers.NonValidated)
            {
                if (dropsLength && string.Equals(name, "Content-Length", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                foreach (var value in values)
                {
                    Headers.TryAddWithoutValidation(name, value);
                }
            }
        }

        // Belirteç zaten iptalse akışı hedef bırakmıştır ve END_STREAM doğru sonuçtur.
        public void OnResponseDiscarding()
        {
            if (!_bodyToken.IsCancellationRequested)
            {
                _discarding = true;
            }
        }

        // Yanıtın kapanması gövdeyi kestiyse belirteç şimdi iptaldir. İptal değilse yanıtın okunmamış gövdesi yoktur (ör.
        // gövdesiz 303) ve yükleme sürer; akışı bundan sonra ancak hedef bırakır. İşaret kalsaydı o akış hedefte açık
        // kalırdı. Serileştirme başlamadıysa belirteç bilinmez ve işaret kalır.
        public void OnResponseDiscarded()
        {
            if (_bodyToken is { CanBeCanceled: true, IsCancellationRequested: false })
            {
                _discarding = false;
            }
        }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            SerializeToStreamAsync(stream, context, CancellationToken.None);

        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context,
            CancellationToken cancellationToken)
        {
            _bodyToken = cancellationToken;
            var body = new RequestBodyStream(stream, _contentLength);
            try
            {
                await _inner.CopyToAsync(body, context, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception) when (IsReleased(cancellationToken))
            {
                // Hedef gövdenin kalanını istemiyor. Hata taşınsaydı HTTP istemcisi akışı kapatmazdı.
            }

            // YARP hedefe yazım hatasında ve süre dolunca hata fırlatmadan döner. HTTP istemcisi sessiz dönüşü tam gövde
            // sayar ve END_STREAM yazardı. Bayt sayacı yazımdan önce artar; koşul bu yüzden uzunluğa bakmaz.
            _requestToken.ThrowIfCancellationRequested();
            if (_discarding)
            {
                // İşaret var, belirteç iptal değilse gövde sonuna kadar gitmiştir.
                cancellationToken.ThrowIfCancellationRequested();
            }

            if (body.BytesWritten < _contentLength && IsReleased(cancellationToken))
            {
                await CloseAsync(stream).ConfigureAwait(false);
            }
        }

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _inner.Dispose();
            }

            base.Dispose(disposing);
        }

        // HTTP istemcisi gönderimi, akışı hedef bırakınca kendi belirteciyle keser. İstemci koptuğunda ve süre dolduğunda
        // istek belirteci de iptaldir: yarım gövde hedefe tamamlanmış görünmemelidir. HTTP/1.1'de iki belirteç aynıdır.
        // Gateway'in bıraktığı yanıtta HTTP istemcisi aynı belirteci iptal eder; işaret iptalden önce konur ve bu yüzden
        // iptalden sonra okunur.
        private bool IsReleased(CancellationToken cancellationToken) =>
            _http2 && cancellationToken.IsCancellationRequested && !_discarding && !_requestToken.IsCancellationRequested;

        // HTTP istemcisi bildirilen uzunluktan kısa gövdeyi hata sayar ve END_STREAM yazmaz. Sayacını göndermeden önce
        // artırır: bildirilen uzunluğu aşan yazımı beklemeden reddeder ve gövdeyi tamamlanmış sayar. Bellek bu yüzden
        // okunmaz; okunursa istemcinin davranışı değişmiştir ve hata taşınır.
        private static async Task CloseAsync(Stream stream)
        {
            try
            {
                using var memory = new UnreadableMemory(ClosingWriteBytes);
                await stream.WriteAsync(memory.Memory, CancellationToken.None).ConfigureAwait(false);
            }
            catch (HttpRequestException)
            {
                // Beklenen ret.
            }
        }
    }

    /// <summary>Her yazımdan sonra boşaltan yazma akışı. Hedef akışın sahibi değildir ve onu kapatmaz.</summary>
    private sealed class RequestBodyStream(Stream destination, long? contentLength) : Stream
    {
        /// <summary>Yazımına başlanan bayt; HTTP istemcisinin sayacı gibi yazımdan önce artar.</summary>
        internal long BytesWritten { get; private set; }

        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        // Gövdenin her parçası için çağrılır; havuzlu durum makinesi parça başına ayırmayı önler.
        [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            BytesWritten += buffer.Length;
            await destination.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);

            // Bildirilen uzunluğu tamamlayan yazımı HTTP istemcisi kendisi boşaltır: tek parça gelen küçük gövdede ek
            // boşaltma olmaz.
            if (BytesWritten != contentLength)
            {
                await destination.FlushAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override Task FlushAsync(CancellationToken cancellationToken) =>
            destination.FlushAsync(cancellationToken);

        // İstek yolunda senkron G/Ç yoktur.
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Flush() => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }

    /// <summary>Yalnız uzunluğu olan bellek: baytı yoktur ve okunması hatadır.</summary>
    private sealed class UnreadableMemory(int length) : MemoryManager<byte>
    {
        // Taban sınıfın özelliği uzunluğu GetSpan'den okur.
        public override Memory<byte> Memory => CreateMemory(length);

        public override Span<byte> GetSpan() => throw Unreadable();

        public override MemoryHandle Pin(int elementIndex = 0) => throw Unreadable();

        public override void Unpin()
        {
        }

        protected override void Dispose(bool disposing)
        {
        }

        private static InvalidOperationException Unreadable() =>
            new("The closing write of a released request body has no bytes to read.");
    }
}
