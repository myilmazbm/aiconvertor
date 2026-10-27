using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Hosting;

/// <summary>
/// Konsolun 3xx gövde koruması (T-M8-DZ-02 Kapsam 4; docs/konsol.md "Oturum"): konsolun her 3xx yanıtı gövdesizdir. Konsol
/// dalında oturum kapısından önce çalışır ve yanıt gövdesini bir akışla sarar: yazma anında durum kodu 300–399 ise
/// yazılan atılır, değilse iç akışa geçer. Flush iletilir; tampon yoktur. İstek sonunda özgün gövde geri konur.
/// </summary>
/// <remarks>
/// Neden: statik SSR'da form işleyicisinin yönlendirmesi sayfa render edildikten sonra kurulur ve çerçeve render edilen
/// sayfayı yine de yanıta yazabilir. Linux kapısında (ASP.NET Core 10.0.12) 302'nin gövdesi sayfanın HTML'idir; çerçeve
/// onu akış güncellemesi yolunda yazar (M8 kabulü tur 1). Davranış çerçeve sürümüne bağlıdır; koruma ondan bağımsızdır.
/// </remarks>
internal sealed class RedirectBodyGuard(RequestDelegate next)
{
    public async Task InvokeAsync(HttpContext context)
    {
        var response = context.Response;
        var original = response.Body;
        response.Body = new GuardStream(original, response);
        try
        {
            await next(context);
        }
        finally
        {
            // Özgün akışa dönüş önceki gövde özelliğini de geri koyar (HttpResponse.Body'nin kuralı).
            response.Body = original;
        }
    }

    /// <summary>Yazma anındaki durum koduna göre yazılanı geçiren ya da atan akış.</summary>
    private sealed class GuardStream(Stream inner, HttpResponse response) : Stream
    {
        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        private bool Redirect => response.StatusCode is >= 300 and <= 399;

        public override void Flush() => inner.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

        public override void Write(byte[] buffer, int offset, int count)
        {
            if (!Redirect)
            {
                inner.Write(buffer, offset, count);
            }
        }

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            if (!Redirect)
            {
                inner.Write(buffer);
            }
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            Redirect ? Task.CompletedTask : inner.WriteAsync(buffer, offset, count, cancellationToken);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            Redirect ? ValueTask.CompletedTask : inner.WriteAsync(buffer, cancellationToken);

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
