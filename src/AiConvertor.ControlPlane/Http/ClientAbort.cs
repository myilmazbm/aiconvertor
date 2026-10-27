using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.ControlPlane.Http;

/// <summary>
/// İstemci iptali kuralı (5bM-7): yönetim hattı ve iç dinleyici aynı sınıflandırmayı kullanır. İptal edilen ya da sıfırlanan
/// istekte yazılacak yanıt yoktur ve olay bir sunucu hatası değildir.
/// </summary>
internal static class ClientAbort
{
    /// <summary>
    /// İstemci isteği iptal etti ya da akışı/bağlantıyı sıfırladıysa true. HTTP/2 RST_STREAM ve TCP sıfırlaması gövde
    /// okumasını <see cref="IOException"/> ile bitirir; <c>RequestAborted</c> iptali ise sonradan sıralanır. Bu yüzden
    /// yalnız token'a bakmak yetmez.
    /// </summary>
    internal static bool IsClientAbort(Exception exception, HttpContext context) => exception switch
    {
        // Bir IOException'dır ama istemcinin bozuk ya da sınırı aşan gövdesidir; yanıt başladıysa sunucu hatası sayılır.
        BadHttpRequestException => false,
        IOException => true, // ConnectionResetException, HTTP/2 akış sıfırlaması
        ConnectionAbortedException => true, // OperationCanceledException türevi; token'dan önce gelebilir
        OperationCanceledException => context.RequestAborted.IsCancellationRequested,
        _ => false,
    };
}
