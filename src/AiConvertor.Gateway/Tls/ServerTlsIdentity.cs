using System.Diagnostics.CodeAnalysis;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AiConvertor.Core.Security;
using AiConvertor.Gateway.Snapshots;
using Microsoft.Extensions.Logging;

namespace AiConvertor.Gateway.Tls;

/// <summary>
/// HTTPS trafik dinleyicisinin sunucu TLS kimliği (K-031 (e), mimari §1.5). Bağlam derleme sırasında, takastan önce
/// kurulur (<see cref="TryPrepare(string, string, out SslStreamCertificateContext?)"/>) ve derlenmiş snapshot'la
/// birlikte etkinleşir; el sıkışma bağlamı etkin <see cref="CompiledSnapshot"/>'tan okur. Malzeme değişmedikçe aynı
/// bağlam yeniden kullanılır. Takastan sonra etkin olmayan bağlam emekli olur. Emekli bağlam
/// <see cref="TlsCertificates.RetirementDelay"/> (10 dk) sonra dispose edilir: o ana dek başlamış el sıkışmalar
/// tamamlanır, kurulmuş bağlantılar sürer; dispose'dan sonra o sertifikayla yeni el sıkışma yapılmaz. Süre Core'un
/// sabitidir; zamanlayıcı bu sınıfındır (emeklilik log ve metrik üretir). DI tekilidir; DI dispose'unda (Kestrel
/// durduktan sonra) güncel ve emekli bütün bağlamlar dispose edilir. Bağlamın yaprağı her iki yolda
/// <see cref="TlsCertificates.Release"/> ile bırakılır: Windows'ta anahtarı, açık bağlantıların kopyaları beklenmeden
/// anahtar deposundan adıyla silinir; keystore rotasyonu depoda anahtar biriktirmez.
/// </summary>
internal sealed partial class ServerTlsIdentity : ISnapshotObserver, IDisposable
{
    private readonly TimeProvider _time;
    private readonly ILogger<ServerTlsIdentity> _logger;
    private readonly GatewayMetrics? _metrics;
    private readonly Func<X509Certificate2, X509Certificate2Collection, SslStreamCertificateContext> _createContext;

    // Kurulum, takas uzlaştırması, emeklilik zamanlayıcısı ve dispose bu kilitle sıralanır. İstek yolu dokunmaz.
    private readonly Lock _lock = new();
    private readonly List<PreparedContext> _pending = [];
    private readonly List<PreparedContext> _retired = [];
    private PreparedContext? _active;
    private bool _disposed;
    private int _preparedCount;

    /// <param name="time">Emeklilik zamanlayıcısının saati.</param>
    /// <param name="logger">Kurulum hatası ve emeklilik logları.</param>
    /// <param name="metrics">Emeklilik sayacı; null ise sayılmaz.</param>
    /// <param name="createContext">
    /// Bağlam kurucusu; null ise <c>SslStreamCertificateContext.Create(yaprak, ara sertifikalar, offline: true)</c>.
    /// Yalnız testler hata enjekte etmek için verir.
    /// </param>
    public ServerTlsIdentity(TimeProvider time, ILogger<ServerTlsIdentity> logger, GatewayMetrics? metrics = null,
        Func<X509Certificate2, X509Certificate2Collection, SslStreamCertificateContext>? createContext = null)
    {
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(logger);
        _time = time;
        _logger = logger;
        _metrics = metrics;

        // Çevrimdışı bağlam: zincir kurulurken AIA indirilmez, OCSP zımbalanmaz (K-031 (e)).
        _createContext = createContext
            ?? ((leaf, intermediates) => SslStreamCertificateContext.Create(leaf, intermediates, offline: true));
    }

    /// <summary>Yeni kurulan bağlam sayısı; yeniden kullanım saymaz.</summary>
    internal int PreparedCount => Volatile.Read(ref _preparedCount);

    /// <summary>Emekli olup sertifikaları henüz dispose edilmemiş bağlam sayısı.</summary>
    internal int RetiredCount
    {
        get
        {
            lock (_lock)
            {
                return _retired.Count;
            }
        }
    }

    /// <summary>
    /// Malzemenin bağlamını verir. Malzeme kimliği etkin ya da henüz etkinleşmemiş bir bağlamınkiyle aynıysa aynı nesne
    /// döner; değilse zincir ve anahtar yüklenir (<see cref="ServerCertificateMaterial.TryLoad"/>), TLS'e hazırlanır ve
    /// çevrimdışı bağlam kurulur. Hata istisna değil false'tur.
    /// </summary>
    internal bool TryPrepare(string certificateChainPem, string privateKeyPem,
        [NotNullWhen(true)] out SslStreamCertificateContext? context) =>
        TryPrepare(certificateChainPem, privateKeyPem, revision: 0, environment: string.Empty, out context);

    /// <summary>
    /// <see cref="TryPrepare(string, string, out SslStreamCertificateContext?)"/>; <paramref name="revision"/> ve
    /// <paramref name="environment"/> yalnız <c>TlsServerIdentityFailed</c> logu içindir. Log PEM, yol ve anahtar
    /// içermez.
    /// </summary>
    internal bool TryPrepare(string certificateChainPem, string privateKeyPem, long revision, string environment,
        [NotNullWhen(true)] out SslStreamCertificateContext? context)
    {
        ArgumentNullException.ThrowIfNull(certificateChainPem);
        ArgumentNullException.ThrowIfNull(privateKeyPem);
        ArgumentNullException.ThrowIfNull(environment);
        context = null;

        var materialId = MaterialId(certificateChainPem, privateKeyPem);
        lock (_lock)
        {
            if (_disposed)
            {
                return false;
            }

            if (Find(materialId) is { } existing)
            {
                context = existing.Context;
                return true;
            }
        }

        PreparedContext prepared;
        try
        {
            prepared = Create(certificateChainPem, privateKeyPem, materialId);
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
                _pending.Add(prepared);
                _preparedCount++;
                context = prepared.Context;
                return true;
            }
        }

        prepared.DisposeCertificates();
        return false;
    }

    /// <summary>
    /// Etkin snapshot'ın bağlamını etkin bağlam yapar. Önceki etkin bağlam farklıysa (ya da artık bağlam yoksa) emekli
    /// olur; takas edilmeden kalmış kurulumlar da emekli olur.
    /// </summary>
    public void OnSwapped(CompiledSnapshot current)
    {
        ArgumentNullException.ThrowIfNull(current);
        var context = current.ServerCertificateContext;
        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            PreparedContext? next = null;
            if (context is not null)
            {
                next = _active is not null && ReferenceEquals(_active.Context, context)
                    ? _active
                    : _pending.Find(identity => ReferenceEquals(identity.Context, context));
            }

            if (_active is not null && !ReferenceEquals(_active, next))
            {
                Retire(_active);
            }

            // Takası başarısız olmuş bir derlemenin kurulumu hiç etkinleşmez; aynı kuralla bırakılır.
            foreach (var identity in _pending)
            {
                if (!ReferenceEquals(identity, next))
                {
                    Retire(identity);
                }
            }

            _pending.Clear();
            _active = next;
        }
    }

    /// <summary>Zamanlayıcıları durdurur ve güncel, bekleyen ve emekli bağlamların sertifikalarını dispose eder.</summary>
    public void Dispose()
    {
        List<PreparedContext> identities = [];
        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            if (_active is not null)
            {
                identities.Add(_active);
            }

            identities.AddRange(_pending);
            identities.AddRange(_retired);
            _active = null;
            _pending.Clear();
            _retired.Clear();
        }

        foreach (var identity in identities)
        {
            identity.RetireTimer?.Dispose();
            identity.DisposeCertificates();
        }
    }

    // SHA-256(UTF-8(zincir) ‖ 0x00 ‖ UTF-8(anahtar)). Anahtarın UTF-8 kopyası özetten sonra sıfırlanır. Upstream istemci
    // kimlikleri de bunu kullanır (UpstreamClientIdentities).
    internal static byte[] MaterialId(string certificateChainPem, string privateKeyPem)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(Encoding.UTF8.GetBytes(certificateChainPem));
        hash.AppendData([0]);
        var key = Encoding.UTF8.GetBytes(privateKeyPem);
        try
        {
            hash.AppendData(key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }

        return hash.GetHashAndReset();
    }

    // Kilit tutulurken çağrılır. Kimlik bir anahtarın özetidir; karşılaştırma sabit zamanlıdır.
    private PreparedContext? Find(byte[] materialId)
    {
        if (_active is not null && CryptographicOperations.FixedTimeEquals(_active.MaterialId, materialId))
        {
            return _active;
        }

        foreach (var identity in _pending)
        {
            if (CryptographicOperations.FixedTimeEquals(identity.MaterialId, materialId))
            {
                return identity;
            }
        }

        return null;
    }

    // Yüklenen ara sertifikalar yalnız zincir kurmaya yarar: bağlam zincirin kendi kopyalarını tutar.
    private PreparedContext Create(string certificateChainPem, string privateKeyPem, byte[] materialId)
    {
        if (!ServerCertificateMaterial.TryLoad(certificateChainPem, privateKeyPem, out var leafWithKey,
                out var intermediates))
        {
            throw new CryptographicException("The server certificate material could not be loaded.");
        }

        X509Certificate2? leaf = null;
        try
        {
            leaf = TlsCertificates.PrepareForTls(leafWithKey);
            if (!ReferenceEquals(leaf, leafWithKey))
            {
                leafWithKey.Dispose();
            }

            var context = _createContext(leaf, intermediates);
            var prefix = Convert.ToHexStringLower(leaf.GetCertHash(HashAlgorithmName.SHA256).AsSpan(0, 8));
            return new PreparedContext(materialId, context, prefix);
        }
        catch
        {
            // Hazırlanan yeni örnek (Windows) Release ile bırakılır: anahtarı depoda kalmaz. Özgün örnek o durumda try
            // içinde bırakılmıştır; aynı örnekse ya da hazırlık başarısızsa yalnız özgün örnek bir kez dispose edilir.
            if (leaf is not null && !ReferenceEquals(leaf, leafWithKey))
            {
                TlsCertificates.Release(leaf);
            }
            else
            {
                leafWithKey.Dispose();
            }

            throw;
        }
        finally
        {
            foreach (var certificate in intermediates)
            {
                certificate.Dispose();
            }
        }
    }

    // Kilit tutulurken çağrılır. Zamanlayıcının bağlamı süreç boyunca bir isteğin yürütme bağlamını tutmasın.
    private void Retire(PreparedContext prepared)
    {
        _retired.Add(prepared);
        var restoreFlow = !ExecutionContext.IsFlowSuppressed();
        if (restoreFlow)
        {
            ExecutionContext.SuppressFlow();
        }

        try
        {
            prepared.RetireTimer = _time.CreateTimer(_ => OnRetireDue(prepared), null,
                TlsCertificates.RetirementDelay, Timeout.InfiniteTimeSpan);
        }
        finally
        {
            if (restoreFlow)
            {
                ExecutionContext.RestoreFlow();
            }
        }
    }

    private void OnRetireDue(PreparedContext prepared)
    {
        lock (_lock)
        {
            // Dispose önce çalıştıysa sertifikalar orada bırakılmıştır.
            if (!_retired.Remove(prepared))
            {
                return;
            }
        }

        prepared.RetireTimer?.Dispose();
        prepared.DisposeCertificates();
        LogRetired(_logger, prepared.Sha256Prefix);
        _metrics?.TlsIdentityRetired();
    }

    [LoggerMessage(EventId = 1, EventName = "TlsServerIdentityFailed", Level = LogLevel.Error,
        Message = "The server TLS context of snapshot revision {Revision} of environment {Environment} could not be "
            + "prepared ({ExceptionType}).")]
    private static partial void LogFailed(ILogger logger, long revision, string environment, string exceptionType);

    [LoggerMessage(EventId = 2, EventName = "TlsServerIdentityRetired", Level = LogLevel.Debug,
        Message = "A retired server TLS context was disposed (certificate SHA-256 {Sha256Prefix}).")]
    private static partial void LogRetired(ILogger logger, string sha256Prefix);

    /// <summary>Kurulmuş bir bağlam: malzeme kimliği, bağlam ve yaprağın SHA-256'sının ilk 16 hex'i.</summary>
    private sealed class PreparedContext(byte[] materialId, SslStreamCertificateContext context, string sha256Prefix)
    {
        public byte[] MaterialId { get; } = materialId;

        public SslStreamCertificateContext Context { get; } = context;

        public string Sha256Prefix { get; } = sha256Prefix;

        /// <summary>Emeklilik zamanlayıcısı; yalnız emekli bağlamda kuruludur.</summary>
        public ITimer? RetireTimer { get; set; }

        // Bağlamın dispose yöntemi yoktur; sahip olduğu sertifikalar bırakılır. Yaprak hazırlanmış örnektir; ara
        // sertifika kopyalarının özel anahtarı yoktur ve yalnız dispose edilir.
        public void DisposeCertificates()
        {
            TlsCertificates.Release(Context.TargetCertificate);
            foreach (var certificate in Context.IntermediateCertificates)
            {
                certificate.Dispose();
            }
        }
    }
}
