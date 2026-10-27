using System.Net;
using System.Security.Cryptography.X509Certificates;
using AiConvertor.Core.Outbound;
using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace AiConvertor.ControlPlane.Hosting;

/// <summary>
/// Kontrol düzleminin çalışma bilgisi: veri dizini ve dinleyicilerin Kestrel'in bağladığı gerçek adresleri. Kestrel,
/// port 0 ile açılan dinleyicinin gerçek portunu bağlamadan sonra <see cref="ListenOptions"/>'a yazar; port buradan
/// okunur (testler ve <c>all</c> rolü port 0 kullanabilir, docs/mimari.md §3). DI'da tek örnektir.
/// </summary>
public sealed class ControlPlaneRuntimeInfo
{
    private ManagementListener? _management;
    private ListenOptions? _internal;

    internal ControlPlaneRuntimeInfo(string dataDirectory)
    {
        DataDirectory = dataDirectory;
    }

    /// <summary>Veri dizininin mutlak yolu.</summary>
    public string DataDirectory { get; }

    /// <summary>
    /// Yönetim dinleyicisinin portu. Dinleyici yapılandırılmadıysa ya da port 0 ile açılıp henüz bağlanmadıysa
    /// <see cref="InvalidOperationException"/>.
    /// </summary>
    public int ManagementPort => RequireEndPoint(Volatile.Read(ref _management)?.Listen, "management").Port;

    /// <summary>
    /// Konsolun yerel API kanalının hedefi (K-037 (b); docs/mimari.md §7 "Yerel API kanalı"): yönetim dinleyicisinin bağlı
    /// adresi ve portu (<see cref="CreateLocalTarget"/>). HTTPS dinleyicide pin yönetim sertifikasıdır: güncel ya da
    /// emeklilik süresindeki yaprak (<see cref="ManagementCertificateSource.IsServing"/>); düz HTTP'de pin yoktur. Her
    /// okuma yeni bir örnektir. Dinleyici yapılandırılmadıysa ya da henüz bağlanmadıysa
    /// <see cref="InvalidOperationException"/>.
    /// </summary>
    public LocalApiTarget LocalManagementTarget
    {
        get
        {
            var management = Volatile.Read(ref _management);
            var endPoint = RequireEndPoint(management?.Listen, "management");
            var certificates = management?.Certificates;
            return CreateLocalTarget(endPoint, certificates is null
                ? null
                : certificate => certificates.IsServing(certificate.RawDataMemory.Span));
        }
    }

    /// <summary>
    /// İç dinleyicinin portu. Dinleyici yapılandırılmadıysa ya da port 0 ile açılıp henüz bağlanmadıysa
    /// <see cref="InvalidOperationException"/>.
    /// </summary>
    public int InternalPort => InternalEndPoint.Port;

    /// <summary>
    /// İç dinleyicinin bağlandığı adres ve port (her çağrıda yeni örnek). Dinleyici yapılandırılmadıysa ya da port 0 ile
    /// açılıp henüz bağlanmadıysa <see cref="InvalidOperationException"/>.
    /// </summary>
    public IPEndPoint InternalEndPoint => RequireEndPoint(Volatile.Read(ref _internal), "internal");

    // İstek yolu bu değeri istisnasız okur; bağlanmamış dinleyici 0 verir. Gerçek bir bağlantının yerel portu 0 olmaz,
    // ama bellek içi sunucunun (TestServer) isteğinde LocalPort 0'dır: hat ayrımı 0'ı hiçbir istekle eşlemez.
    internal int BoundInternalPort => Volatile.Read(ref _internal)?.IPEndPoint?.Port ?? 0;

    /// <summary>
    /// Bağlı uç noktayı yerel API hedefine eşler: joker adres loopback'e (<c>0.0.0.0</c> → <c>127.0.0.1</c>,
    /// <c>::</c> → <c>::1</c>), öteki adres ve port aynı kalır. <c>localhost</c> dinleyicisinin uç noktası zaten
    /// <c>127.0.0.1</c>'dir. Adres kuralı <see cref="LocalApiTarget"/>'ındır.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="bound"/> null.</exception>
    /// <exception cref="ArgumentException">Pin'siz loopback dışı adres ya da pin'li daima engelli adres.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Port 0.</exception>
    internal static LocalApiTarget CreateLocalTarget(IPEndPoint bound, Func<X509Certificate2, bool>? pin)
    {
        ArgumentNullException.ThrowIfNull(bound);
        var address = bound.Address.Equals(IPAddress.Any) ? IPAddress.Loopback
            : bound.Address.Equals(IPAddress.IPv6Any) ? IPAddress.IPv6Loopback
            : bound.Address;
        return new LocalApiTarget(new IPEndPoint(address, bound.Port), pin);
    }

    /// <summary>
    /// Yönetim dinleyicisini ve HTTPS'te sertifika kaynağını kaydeder; ikisi tek okumayla görünür. Düz HTTP'de kaynak
    /// null'dır.
    /// </summary>
    internal void SetManagement(ListenOptions listenOptions, ManagementCertificateSource? certificates) =>
        Volatile.Write(ref _management, new ManagementListener(listenOptions, certificates));

    internal void SetInternal(ListenOptions listenOptions) => Volatile.Write(ref _internal, listenOptions);

    private static IPEndPoint RequireEndPoint(ListenOptions? listenOptions, string listener) =>
        listenOptions?.IPEndPoint is { Port: not 0 } endPoint
            ? new IPEndPoint(endPoint.Address, endPoint.Port)
            : throw new InvalidOperationException($"The {listener} listener has not been bound yet.");

    private sealed record ManagementListener(ListenOptions Listen, ManagementCertificateSource? Certificates);
}
