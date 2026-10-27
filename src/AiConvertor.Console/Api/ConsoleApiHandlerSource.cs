using AiConvertor.Core.Outbound;
using AiConvertor.Core.Testing;

namespace AiConvertor.Console.Api;

/// <summary>
/// Konsolun <c>/v1</c> handler kaynağı (K-037 (b)): handler'ı ilk okumada bir kez kurar ve süreç boyunca paylaşır. Üretim
/// kaynağını <see cref="ForTarget"/> kurar (Core'un yerel API kanalı). İç test kancasıdır (docs/mimari.md §5):
/// <c>AiConvertor.Console.Tests</c> DI'daki örneği bellek içi sunucunun handler'ıyla değiştirir.
/// </summary>
/// <remarks>
/// HTTP tipleri yalnız <c>AiConvertor.Console.Api</c> ad alanındadır (Architecture.Tests <c>ConsoleUsageTests</c> (b));
/// DI kaydı bu yüzden yalnız <see cref="ForTarget"/>'ı çağırır.
/// </remarks>
internal sealed class ConsoleApiHandlerSource : IDisposable
{
    private readonly Lazy<HttpMessageHandler> _handler;

    /// <param name="create">Handler'ı kuran fonksiyon; en çok bir kez çağrılır.</param>
    /// <param name="baseAddress"><c>/v1</c> isteklerinin mutlak taban adresi.</param>
    internal ConsoleApiHandlerSource(Func<HttpMessageHandler> create, Uri baseAddress)
        : this(create, baseAddress, testOptions: null)
    {
    }

    // Kurucu private'tır: imzasında HTTP tipi olan private olmayan üyeler izin listesine bağlıdır (ConsoleUsageTests (j));
    // ikinci bir iç kurucu listeyi genişletirdi.
    private ConsoleApiHandlerSource(
        Func<HttpMessageHandler> create, Uri baseAddress, LocalApiChannelTestOptions? testOptions)
    {
        ArgumentNullException.ThrowIfNull(create);
        ArgumentNullException.ThrowIfNull(baseAddress);
        _handler = new Lazy<HttpMessageHandler>(create, LazyThreadSafetyMode.ExecutionAndPublication);
        BaseAddress = baseAddress;
        TestOptions = testOptions;
    }

    /// <summary>Paylaşılan handler; ilk okumada kurulur.</summary>
    internal HttpMessageHandler Handler => _handler.Value;

    /// <summary><c>/v1</c> isteklerinin mutlak taban adresi.</summary>
    internal Uri BaseAddress { get; }

    /// <summary>Kanalın test seçeneği (yalnız testlerin açık DI kaydı); üretimde null'dır.</summary>
    internal LocalApiChannelTestOptions? TestOptions { get; }

    /// <summary>
    /// Üretim kaynağı: handler'ı Core'un yerel API kanalı kurar. <paramref name="testOptions"/> yalnız testlerden gelir;
    /// null ise kanalın ürün ayarları geçerlidir. Aralık dışı süre ilk handler okumasında
    /// <see cref="ArgumentOutOfRangeException"/> verir.
    /// </summary>
    internal static ConsoleApiHandlerSource ForTarget(LocalApiTarget target, LocalApiChannelTestOptions? testOptions = null)
    {
        ArgumentNullException.ThrowIfNull(target);
        return new ConsoleApiHandlerSource(
            () => OutboundGuard.CreateLocalApiHandler(target, testOptions), target.BaseAddress, testOptions);
    }

    /// <summary>Kurulmuşsa handler'ı bırakır (havuzdaki bağlantılar kapanır).</summary>
    public void Dispose()
    {
        if (_handler.IsValueCreated)
        {
            _handler.Value.Dispose();
        }
    }
}
