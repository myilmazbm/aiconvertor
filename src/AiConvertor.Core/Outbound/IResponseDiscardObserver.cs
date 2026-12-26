namespace AiConvertor.Core.Outbound;

/// <summary>
/// Yanıtın okunmadan bırakılacağını öğrenen istek içeriği (K-018). HTTP istemcisi süren gövdeyi, hedef akışı bırakınca da
/// yanıt burada kapatılınca da aynı belirteçle keser; içerik iki durumu yalnız bu bildirimle ayırır.
/// </summary>
public interface IResponseDiscardObserver
{
    /// <summary>
    /// Yanıt okunmadan bırakılmadan hemen önce çağrılır; gövdeyi yazan thread'den farklı bir thread'de olabilir. İstisna
    /// fırlatmaz ve birden çok kez çağrılabilir.
    /// </summary>
    void OnResponseDiscarding();

    /// <summary>
    /// Yanıt kapatıldıktan hemen sonra, kapatanın thread'inde çağrılır. HTTP istemcisi keseceği gövdeyi yanıt kapanırken
    /// keser: o ana dek kesilmeyen gövde sürer. Yanıtı kendisi kapatmayan çağıran (YARP dönüştürücüsü) bunu çağırmaz;
    /// yalnız ilk bildirimi izleyen içerik uygulamaz. İstisna fırlatmaz ve birden çok kez çağrılabilir.
    /// </summary>
    void OnResponseDiscarded()
    {
    }
}
