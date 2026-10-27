using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AiConvertor.ControlPlane.Security;
using AiConvertor.Core.Security;
using AiConvertor.Core.Sync;
using Microsoft.AspNetCore.Server.Kestrel.Https;

namespace AiConvertor.ControlPlane.Sync;

/// <summary>
/// İç dinleyicinin TLS ayarları (K-023, docs/senkron-protokolu.md "İç dinleyici ve iş yükü kimliği"). Her bağlantıda
/// Kestrel'in el sıkışma geri çağrısından çağrılır: önbellekteki sunucu sertifikası verilir, istemci sertifikası istenir
/// ama zorunlu değildir. Sunulan istemci sertifikası iç CA'ya, TimeProvider saatine (süresi en çok 7 gün önce dolmuşsa
/// grace kuralıyla; <see cref="VerificationTime"/>, <see cref="IsInGracePeriod"/>),
/// clientAuth EKU'suna (<see cref="PinnedChain"/>) ve tek Worker URI'sine göre doğrulanır; geçersizse el sıkışma başarısız
/// olur ve ret kaydedilir.
/// </summary>
/// <remarks>
/// Sunucu sertifikası 24 saat geçerlidir (<see cref="InternalCa.ServerCertificateLifetime"/>); bitişine
/// <see cref="RotateBefore"/>'dan az kalınca sonraki el sıkışmada yenisi üretilir. Eski sertifika emekli olur ve
/// <see cref="TlsCertificates.RetirementDelay"/> sonra bırakılır (<see cref="TlsCertificates.Release"/>): o ana dek
/// başlamış el sıkışmalar bitmiştir. Süreyi Core'un emeklilik listesi (<see cref="RetiredCertificates{T}"/>)
/// TimeProvider zamanlayıcısıyla ölçer. <see cref="Dispose"/> (DI kapanışı, Kestrel durduktan sonra) güncel ve emekli
/// bütün sertifikaları bırakır; ondan sonra yeni sertifika üretilmez.
/// </remarks>
internal sealed class InternalTls(InternalCa ca, SyncRejections rejections, TimeProvider time) : IDisposable
{
    /// <summary>Sunucu sertifikasının bitişine bu süreden az kalınca yenisi üretilir.</summary>
    internal static readonly TimeSpan RotateBefore = TimeSpan.FromHours(12);

    private static readonly List<SslApplicationProtocol> ApplicationProtocols =
        [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11];

    private readonly Lock _rotation = new();
    private readonly TimeProvider _time = time;
    private readonly RetiredCertificates<ServerCertificate> _retired =
        new(time, TlsCertificates.RetirementDelay, static retired => TlsCertificates.Release(retired.Certificate));

    private ServerCertificate? _current;
    private bool _disposed;

    /// <summary>Emekli olmuş ama henüz bırakılmamış sunucu sertifikası sayısı.</summary>
    internal int RetiredCount => _retired.Count;

    /// <summary>Kestrel'in el sıkışma geri çağrısı (<c>TlsHandshakeCallbackOptions.OnConnection</c>).</summary>
    public ValueTask<SslServerAuthenticationOptions> CreateOptionsAsync(TlsHandshakeCallbackContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var remote = (context.Connection.RemoteEndPoint as IPEndPoint)?.Address;
        return ValueTask.FromResult(new SslServerAuthenticationOptions
        {
            ServerCertificateContext = CurrentCertificate().Context,
            ClientCertificateRequired = true,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            ApplicationProtocols = ApplicationProtocols,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,

            // SslStream geri çağrıdan önce kendi zincirini kurar; varsayılan politika eksik issuer'ı yapraktaki AIA
            // adresinden indirirdi (istemcinin seçtiği bir adrese CP'den bağlantı). Bu zincirin sonucu kullanılmaz.
            CertificateChainPolicy = new X509ChainPolicy
            {
                DisableCertificateDownloads = true,
                RevocationMode = X509RevocationMode.NoCheck,
            },
            RemoteCertificateValidationCallback = (_, certificate, presented, _) =>
                ValidateClientCertificate(certificate, presented, remote),
        });
    }

    public void Dispose()
    {
        lock (_rotation)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _retired.Dispose();
            if (_current is { } current)
            {
                TlsCertificates.Release(current.Certificate);
            }

            Volatile.Write(ref _current, null);
        }
    }

    /// <summary>
    /// Önbellekteki sunucu sertifikası; yoksa ya da bitişine <see cref="RotateBefore"/>'dan az kaldıysa (TimeProvider)
    /// kilit altında yenisi kurulur ve eskisi emekli olur.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Nesne dispose edildi; yeni sertifika üretilmez.</exception>
    internal ServerCertificate CurrentCertificate()
    {
        var now = _time.GetUtcNow();
        var current = Volatile.Read(ref _current);
        if (IsFresh(current, now))
        {
            return current!;
        }

        lock (_rotation)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            current = _current;
            if (IsFresh(current, now))
            {
                return current!;
            }

            var issued = IssueServerCertificate();
            if (current is not null)
            {
                _retired.Retire(current);
            }

            Volatile.Write(ref _current, issued);
            return issued;
        }
    }

    /// <summary>
    /// İstemci sertifikasını doğrular. Sertifika yoksa true döner: TLS'te kabul edilir, karar HTTP katmanında verilir
    /// (sertifikasız bağlantıda yalnız <c>ca</c> ve <c>enroll</c> çalışır).
    /// </summary>
    internal bool ValidateClientCertificate(X509Certificate? certificate, X509Chain? presented, IPAddress? remote)
    {
        if (certificate is null)
        {
            return true;
        }

        bool accepted;
        try
        {
            // SslStream uzak sertifikayı X509Certificate2 olarak verir; başka bir tip beklenmez ve reddedilir.
            accepted = certificate is X509Certificate2 leaf && IsWorkerCertificate(leaf, presented);
        }
        catch (CryptographicException)
        {
            // Bozuk kodlanmış bir uzantı çözülürken fırlar. İstisna SslStream'e taşınmaz; ret olarak sayılır.
            accepted = false;
        }

        if (!accepted)
        {
            rejections.Record(SyncRejections.HandshakeRejected, remote, null);
        }

        return accepted;
    }

    /// <summary>
    /// Sertifika iç CA'ya zincirlenir (yalnız iç CA güvenilir; sunulan ara sertifikalar yalnız zinciri kurmaya yarar ve
    /// en çok 4 tanesi alınır; <see cref="PinnedChain.Verify"/>), TimeProvider saatine göre geçerlidir,
    /// clientAuth EKU'su açıkça vardır ve SAN'ında tek geçerli Worker URI'si vardır.
    /// </summary>
    /// <remarks>
    /// Grace renew (K-023 eki): sertifika grace içindeyse (<see cref="IsInGracePeriod"/>) zincir <c>NotAfter − 1 sn</c>
    /// anında doğrulanır; öteki kurallar aynıdır. Daha eski sertifika burada reddedilir. İç CA kökü ayrıca
    /// <c>now</c>'da geçerli olmalıdır (6cG-2): zincirin geçmişteki anda doğrulanması süresi dolmuş kökü kabul ettirmez.
    /// Böyle bir bağlantıda yalnız <see cref="InternalEndpoint.AllowsExpiredCertificate"/> uç çalışır; karar
    /// yönlendiricidedir. Zincir önce doğrulanır: kimlik uzantısı yalnız iç CA'nın imzaladığı sertifikada çözülür. Bozuk
    /// kodlanmış bir uzantı <see cref="CryptographicException"/> fırlatabilir; çağıran onu ret sayar.
    /// </remarks>
    internal bool IsWorkerCertificate(X509Certificate2 leaf, X509Chain? presented) =>
        IsWorkerCertificate(leaf, presented, ca.Certificate, _time.GetUtcNow());

    /// <summary><see cref="IsWorkerCertificate(X509Certificate2, X509Chain?)"/>'nin kökü ve anı verilen biçimi.</summary>
    internal static bool IsWorkerCertificate(X509Certificate2 leaf, X509Chain? presented, X509Certificate2 root,
        DateTimeOffset now) =>
        IsValidAt(root, now)
        && PinnedChain.Verify(leaf, [root], presented, VerificationTime(leaf, now), InternalCa.ClientAuthOid)
        && WorkloadIdentity.TryGetWorkerIdentity(leaf, out _, out _);

    /// <summary>
    /// Zincirin doğrulandığı an: grace içindeki süresi dolmuş sertifikada <c>NotAfter − 1 sn</c>, aksi halde
    /// <paramref name="now"/>. NotBefore kuralı değişmez: grace yalnız <c>now ≥ NotAfter</c>'da başlar.
    /// </summary>
    internal static DateTimeOffset VerificationTime(X509Certificate2 leaf, DateTimeOffset now)
    {
        var notAfter = CertificateExpiry.NotAfterUtc(leaf);
        return IsInGracePeriod(notAfter, now) ? notAfter - TimeSpan.FromSeconds(1) : now;
    }

    /// <summary>
    /// Kontrol düzleminin tek grace kuralı (K-023 eki): süre dolmuştur (<c>now ≥ NotAfter</c>) ve
    /// <c>now − NotAfter ≤ </c><see cref="SyncProtocol.RenewGracePeriod"/>. El sıkışma (<see cref="VerificationTime"/>) ve
    /// yönlendirici (<see cref="InternalRouter.IsInGrace"/>) bu yöntemi çağırır.
    /// </summary>
    internal static bool IsInGracePeriod(DateTimeOffset notAfter, DateTimeOffset now) =>
        now >= notAfter && now - notAfter <= SyncProtocol.RenewGracePeriod;

    // Geçerlilik aralığı PinnedChain'inkiyle aynıdır: NotBefore dahil, NotAfter hariç, UTC.
    private static bool IsValidAt(X509Certificate2 certificate, DateTimeOffset now) =>
        now >= new DateTimeOffset(certificate.NotBefore.ToUniversalTime(), TimeSpan.Zero)
        && now < CertificateExpiry.NotAfterUtc(certificate);

    private ServerCertificate IssueServerCertificate()
    {
        var issued = ca.IssueServerCertificate();
        X509Certificate2? prepared = null;
        try
        {
            prepared = TlsCertificates.PrepareForTls(issued);
            return new ServerCertificate(
                prepared,
                SslStreamCertificateContext.Create(prepared, additionalCertificates: null, offline: true),
                new DateTimeOffset(prepared.NotAfter.ToUniversalTime(), TimeSpan.Zero));
        }
        catch
        {
            if (prepared is not null)
            {
                TlsCertificates.Release(prepared);
            }

            throw;
        }
        finally
        {
            // Windows'ta hazırlanan sertifika yeni bir örnektir; geçici anahtarlı özgün örnek artık gerekmez.
            if (!ReferenceEquals(prepared, issued))
            {
                issued.Dispose();
            }
        }
    }

    private bool IsFresh(ServerCertificate? current, DateTimeOffset now) =>
        current is not null && current.NotAfter - now >= RotateBefore;

    /// <summary>Önbellekteki sunucu sertifikası, TLS bağlamı ve bitiş anı (UTC).</summary>
    internal sealed record ServerCertificate(
        X509Certificate2 Certificate, SslStreamCertificateContext Context, DateTimeOffset NotAfter);
}
