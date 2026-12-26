using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AiConvertor.Core.Outbound;
using AiConvertor.Core.Security;
using AiConvertor.Gateway.Snapshots;
using Microsoft.Extensions.Logging;

namespace AiConvertor.Gateway.Tls;

/// <summary>
/// Upstream'lere sunulan istemci kimliklerinin kaydı (<c>connection.client_certificate</c>, K-041 (d)). Kimlik derleme
/// sırasında, takastan önce kurulur (<see cref="TryPrepare"/>) ve bağlantı profilinin anahtarıyla
/// (<see cref="Upstreams.UpstreamRuntime.ClientKey"/>) etkinleşir. Malzeme değişmedikçe aynı kimlik yeniden verilir:
/// istemci önbelleği ve açık bağlantılar takası atlatır. Etkin snapshot'ın kullanmadığı kimlik takasta emekli olur ve
/// <see cref="TlsCertificates.RetirementDelay"/> (10 dk) sonra bırakılır. DI tekilidir; DI dispose'unda bütün kimlikler
/// bırakılır.
/// </summary>
/// <remarks>
/// Emekli kimlik geri verilmez: bırakılma zamanı kurulmuştur ve etkin bir snapshot'ta kullanılamaz hâle gelirdi. Malzeme
/// dönerse yeni sürümlü kimlik kurulur; istemci önbelleği onu eskisinden ayırır.
/// </remarks>
internal sealed partial class UpstreamClientIdentities : ISnapshotObserver, IDisposable
{
    private readonly ILogger<UpstreamClientIdentities> _logger;
    private readonly Func<X509Certificate2, X509Certificate2Collection, long, OutboundClientIdentity> _createIdentity;
    private readonly RetiredCertificates<OutboundClientIdentity> _retired;

    // Kurulum, takas uzlaştırması ve dispose bu kilitle sıralanır. İstek yolu dokunmaz.
    private readonly Lock _lock = new();

    // Etkin ve henüz etkinleşmemiş kimlikler. Ayrı tutulmazlar: ikisi de yeniden verilir ve takasta aynı kurala uyar.
    private readonly List<PreparedIdentity> _prepared = [];
    private long _lastVersion;
    private int _preparedCount;
    private bool _disposed;

    /// <param name="time">Emeklilik zamanlayıcısının saati.</param>
    /// <param name="logger">Kurulum hatası logu.</param>
    /// <param name="createIdentity">
    /// Kimlik kurucusu; yaprağın sahipliğini hatada da alır. null ise
    /// <see cref="OutboundClientIdentity.Create(X509Certificate2, X509Certificate2Collection, long)"/>. Yalnız testler
    /// hata enjekte etmek için verir.
    /// </param>
    public UpstreamClientIdentities(TimeProvider time, ILogger<UpstreamClientIdentities> logger,
        Func<X509Certificate2, X509Certificate2Collection, long, OutboundClientIdentity>? createIdentity = null)
    {
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(logger);
        _logger = logger;
        _createIdentity = createIdentity ?? OutboundClientIdentity.Create;
        _retired = new RetiredCertificates<OutboundClientIdentity>(time, TlsCertificates.RetirementDelay,
            static identity => identity.Release());
    }

    /// <summary>Yeni kurulan kimlik sayısı; yeniden kullanım saymaz.</summary>
    internal int PreparedCount => Volatile.Read(ref _preparedCount);

    /// <summary>Emekli olup henüz bırakılmamış kimlik sayısı.</summary>
    internal int RetiredCount => _retired.Count;

    /// <summary>
    /// Malzemenin kimliğini verir. Malzeme etkin ya da henüz etkinleşmemiş bir kimliğinkiyle aynıysa aynı nesne döner;
    /// değilse zincir ve anahtar yüklenir ve yeni sürümlü kimlik kurulur. Hata istisna değil false'tur.
    /// <paramref name="revision"/> ve <paramref name="environment"/> yalnız hata logu içindir; log PEM, keystore adı ve
    /// anahtar içermez.
    /// </summary>
    internal bool TryPrepare(string certificateChainPem, string privateKeyPem, long revision, string environment,
        [NotNullWhen(true)] out OutboundClientIdentity? identity)
    {
        ArgumentNullException.ThrowIfNull(certificateChainPem);
        ArgumentNullException.ThrowIfNull(privateKeyPem);
        ArgumentNullException.ThrowIfNull(environment);
        identity = null;

        var materialId = ServerTlsIdentity.MaterialId(certificateChainPem, privateKeyPem);
        long version;
        lock (_lock)
        {
            if (_disposed)
            {
                return false;
            }

            identity = _prepared.Find(p => CryptographicOperations.FixedTimeEquals(p.MaterialId, materialId))?.Identity;
            if (identity is not null)
            {
                return true;
            }

            version = ++_lastVersion;
        }

        OutboundClientIdentity created;
        try
        {
            created = Create(certificateChainPem, privateKeyPem, version);
        }
        catch (Exception ex)
        {
            // Fail-closed: istisna nesnesi ve mesajı yazılmaz; mesaj yol ya da malzeme taşıyabilir (MR-11).
            LogFailed(_logger, revision, environment, ex.GetType().FullName ?? ex.GetType().Name);
            return false;
        }

        lock (_lock)
        {
            if (!_disposed)
            {
                _prepared.Add(new PreparedIdentity(materialId, created));
                _preparedCount++;
                identity = created;
                return true;
            }
        }

        created.Release();
        return false;
    }

    /// <summary>
    /// Etkin snapshot'ın upstream'lerinde geçmeyen her kimliği emekli eder: önceki snapshot'ın kimlikleri ve takas
    /// edilmeden kalmış kurulumlar (başarısız derleme).
    /// </summary>
    public void OnSwapped(CompiledSnapshot current)
    {
        ArgumentNullException.ThrowIfNull(current);

        // Değer değil başvuru eşitliği: bırakılacak olan nesnedir.
        var active = new HashSet<OutboundClientIdentity>(ReferenceEqualityComparer.Instance);
        foreach (var upstream in current.Upstreams)
        {
            if (upstream.ClientKey.Options.ClientIdentity is { } identity)
            {
                active.Add(identity);
            }
        }

        lock (_lock)
        {
            for (var i = _prepared.Count - 1; i >= 0; i--)
            {
                var identity = _prepared[i].Identity;
                if (!active.Contains(identity))
                {
                    _prepared.RemoveAt(i);
                    _retired.Retire(identity);
                }
            }
        }
    }

    /// <summary>Etkin, bekleyen ve emekli bütün kimlikleri bırakır; sonraki kurulumlar reddedilir.</summary>
    public void Dispose()
    {
        PreparedIdentity[] prepared;
        lock (_lock)
        {
            _disposed = true;
            prepared = [.. _prepared];
            _prepared.Clear();
        }

        foreach (var item in prepared)
        {
            item.Identity.Release();
        }

        _retired.Dispose();
    }

    // Yaprağın sahipliği kurucuya geçer. Ara sertifikalar yalnız zincir kurmaya yarar: bağlam kendi kopyalarını tutar.
    private OutboundClientIdentity Create(string certificateChainPem, string privateKeyPem, long version)
    {
        if (!ServerCertificateMaterial.TryLoad(certificateChainPem, privateKeyPem, out var leaf, out var intermediates))
        {
            throw new CryptographicException("The client certificate material could not be loaded.");
        }

        try
        {
            return _createIdentity(leaf, intermediates, version);
        }
        finally
        {
            foreach (var certificate in intermediates)
            {
                certificate.Dispose();
            }
        }
    }

    [LoggerMessage(EventId = 1, EventName = "TlsUpstreamIdentityFailed", Level = LogLevel.Error,
        Message = "An upstream client identity of snapshot revision {Revision} of environment {Environment} could not be "
            + "prepared ({ExceptionType}).")]
    private static partial void LogFailed(ILogger logger, long revision, string environment, string exceptionType);

    private sealed record PreparedIdentity(byte[] MaterialId, OutboundClientIdentity Identity);
}
