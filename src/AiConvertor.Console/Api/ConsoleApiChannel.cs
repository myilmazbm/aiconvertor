namespace AiConvertor.Console.Api;

/// <summary>
/// Konsolun paylaşılan <c>/v1</c> kanalı (T-M8-07 Tasarım 2; K-037 (b)): süreç başına tek
/// <see cref="HttpMessageInvoker"/>. İlk okumada <see cref="ConsoleApiHandlerSource.Handler"/>'la kurulur ve uygulama
/// durunca DI tarafından dispose edilir. Handler'ın sahibi kaynaktır; invoker onu bırakmaz.
/// </summary>
internal sealed class ConsoleApiChannel(ConsoleApiHandlerSource source) : IDisposable
{
    private readonly Lazy<HttpMessageInvoker> _invoker = new(
        () => new HttpMessageInvoker(source.Handler, disposeHandler: false), LazyThreadSafetyMode.ExecutionAndPublication);

    /// <summary>Paylaşılan invoker; ilk okumada kurulur. Eşzamanlı isteklerde güvenlidir.</summary>
    internal HttpMessageInvoker Invoker => _invoker.Value;

    /// <summary><c>/v1</c> isteklerinin mutlak taban adresi.</summary>
    internal Uri BaseAddress => source.BaseAddress;

    /// <summary>Kurulmuşsa invoker'ı bırakır; sonraki istekler <see cref="ObjectDisposedException"/> alır.</summary>
    public void Dispose()
    {
        if (_invoker.IsValueCreated)
        {
            _invoker.Value.Dispose();
        }
    }
}
