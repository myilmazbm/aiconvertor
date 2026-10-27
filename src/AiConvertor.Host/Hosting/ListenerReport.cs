namespace AiConvertor.Host.Hosting;

/// <summary>
/// Dinleyici raporunun log olayı (<c>ListenerBound</c>): her bağlı dinleyici için düzlem, dinleyici ve gerçek port bir kez
/// yazılır. İşletmeci port 0 ile açılan dinleyicinin portunu, E2E düzeneği süreç olarak başlatılan ürünün portlarını
/// buradan okur. JSON konsol biçimlendiricisi olay adını yazmaz; okuyucular olayı <see cref="Category"/> ve
/// <see cref="ListenerBoundEventId"/> ile tanır. Portları okuyan bağlantı kodu <c>ListenerReporting</c>'tedir; bu tip
/// rol tiplerine başvurmaz.
/// </summary>
internal static partial class ListenerReport
{
    /// <summary>Olayın log kategorisi.</summary>
    internal const string Category = "AiConvertor.Host.ListenerReport";

    internal const int ListenerBoundEventId = 1;

    // Düzlemler.
    internal const string ControlPlane = "control-plane";
    internal const string Worker = "worker";
    internal const string Gateway = "gateway";

    // Dinleyiciler.
    internal const string Management = "management";
    internal const string Internal = "internal";
    internal const string Traffic = "traffic";
    internal const string Operations = "operations";
    internal const string Https = "https";

    [LoggerMessage(EventId = ListenerBoundEventId, EventName = "ListenerBound", Level = LogLevel.Information,
        Message = "Listener bound: {Plane} {Listener} {Port}")]
    internal static partial void ListenerBound(ILogger logger, string plane, string listener, int port);
}
