using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AiConvertor.Agent.State;
using AiConvertor.Core.Security;

namespace AiConvertor.Agent.Identity;

/// <summary>
/// Worker'ın güncel istemci sertifikası (docs/senkron-protokolu.md "Ajan: kayıt ve yenileme"). Bileşen kanalı kurulurken
/// <see cref="ForHandshake"/> bir kez çağrılır ve dönen kopya kanalın ömrü boyunca sunulur (K-030; sertifika kanala
/// bağlıdır). Yenileme güncel sertifikayı değiştirir; sonra kurulan kanallar (yeni trafik dönemi, sonraki yenileme
/// denemesi) yeni sertifikayı sunar.
/// </summary>
/// <remarks>
/// <para>
/// Yenilemede eski sertifika emekli olur ve <see cref="TlsCertificates.RetirementDelay"/> sonra (TimeProvider)
/// bırakılır: o ana dek başlamış el sıkışmalar bitmiştir ve açık bağlantılar (olay akışı en çok 5 dk) anahtara bir daha
/// erişmez. Süre Core'un sabitidir; zamanlayıcı bu sınıfındır (oturum sonu emeklileri süreden önce bırakır). Oturum
/// bitince (<see cref="ReleaseRetired"/>) ve Agent kapanınca (<see cref="Dispose"/>) emekliler, kapanışta güncel
/// sertifika da bırakılır. Bırakma Core'un <see cref="TlsCertificates.Release"/>'idir ve iki platformda farklıdır:
/// </para>
/// <list type="bullet">
/// <item>Windows'ta hazırlanmış sertifikanın anahtarı kullanıcının anahtar deposundadır
/// (<see cref="TlsCertificates.PrepareForTls"/>). Dispose dosyayı ancak son kopya da bırakılınca siler; el sıkışmaya
/// verilen çoğaltmalar GC'ye bırakılır. Bu yüzden anahtarın adı dispose'tan önce okunur ve anahtar dispose'tan sonra
/// adıyla silinir: depoda dosya birikmez. Süren bir el sıkışma çökmeden taşıma hatasıyla biter.</item>
/// <item>Diğer platformlarda anahtar bellektedir; sertifika yalnız dispose edilir. El sıkışmaya verilen kopya kendi
/// başvurularını taşır ve etkilenmez.</item>
/// </list>
/// </remarks>
internal sealed class WorkerCredentials : IDisposable
{
    // Windows'ta el sıkışmaya verilen çoğaltma, kaynağını GC'den korur: süren bir el sıkışma ya da açık bir bağlantı
    // varken eski sertifika sonlandırılıp anahtarı silinmez. Diğer platformlarda kopya kendi başvurularını taşır.
    private static readonly ConditionalWeakTable<X509Certificate2, X509Certificate2> HandshakeOwners = new();

    private readonly Lock _lock = new();
    private readonly TimeProvider _timeProvider;
    private readonly List<Retirement> _retired = [];
    private X509Certificate2? _current;
    private bool _disposed;

    /// <summary>Emeklilik süresi sistem saatiyle ölçülür.</summary>
    internal WorkerCredentials()
        : this(TimeProvider.System)
    {
    }

    /// <param name="timeProvider">Emeklilik süresinin saati; testlerde sahte saat.</param>
    internal WorkerCredentials(TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(timeProvider);
        _timeProvider = timeProvider;
    }

    /// <summary>Özel anahtarlı, TLS'e hazırlanmış güncel sertifika; yüklenemediyse ya da henüz yoksa null.</summary>
    internal X509Certificate2? Current => Volatile.Read(ref _current);

    /// <summary>Emekli olmuş ama henüz bırakılmamış sertifika sayısı.</summary>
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
    /// TLS el sıkışmasına verilecek istemci sertifikası; güncel sertifika yoksa ya da nesne dispose edildiyse null.
    /// Bileşen kanalı kurulurken bunu bir kez alır ve sabit sertifikası yapar (K-030). Dönen nesne dispose edilmez, GC'ye
    /// bırakılır (pM-2): kanal ya da trafik dönemi bırakılırken de dispose edilmez.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Güncel nesnenin kendisi değil, aynı yerel sertifikaya kendi başvurusunu taşıyan yeni bir nesne döner.
    /// SocketsHttpHandler'ın bağlantı kurulumu istek iptal edilip handler dispose edildikten sonra sürer ve el sıkışma
    /// sertifikanın yerel tutamacını ham işaretçiyle okur. Güncel nesne verilseydi kapanıştaki dispose, süren bir el
    /// sıkışmanın okuduğu tutamacı serbest bırakabilirdi:
    /// </para>
    /// <list type="bullet">
    /// <item>Windows'ta SChannel'ın <c>AcquireCredentialsHandle</c>'ı bağlamı okur; süreç erişim ihlaliyle çöker
    /// (T-M5b-DZ-09).</item>
    /// <item>Linux'ta SslStream istemci sertifikasının zincirini kurar; OpenSSL'in <c>X509_STORE_CTX</c>'i yaprağı
    /// başvuru almadan tutar. Serbest kalan X509 okunur ve yerel yığın bozulur; süreç glibc iletisiyle ya da SIGSEGV
    /// ile çöker (T-M6-DZ-05).</item>
    /// </list>
    /// <para>
    /// Windows'ta nesne aynı bağlama (<c>CERT_CONTEXT</c>) ikinci bir başvurudur. Diğer platformlarda tutamaçtan
    /// kurulan kopya özel anahtarı taşımaz; nesne kopya kurucusuyla kurulur ve X509'a ve anahtara (EVP_PKEY) ayrı ayrı
    /// başvuru alır. Kapanışta güncel sertifika yine bırakılır; süren el sıkışma çökmeden biter.
    /// </para>
    /// </remarks>
    internal X509Certificate2? ForHandshake()
    {
        // Kilit, Dispose'un tutamacı kopyalama sırasında bırakmasını önler.
        lock (_lock)
        {
            var current = _current;
            if (current is null)
            {
                return null;
            }

            if (!OperatingSystem.IsWindows())
            {
                // Kopya kendi başvurularını taşır; kaynağın dispose'u ya da sonlandırılması onu etkilemez.
                return new X509Certificate2(current);
            }

            var duplicate = new X509Certificate2(current.Handle);
            HandshakeOwners.Add(duplicate, current);
            return duplicate;
        }
    }

    /// <summary>
    /// Kimliğin sertifikasını ve anahtarını yükler, <see cref="TlsCertificates.PrepareForTls"/>'tan geçirir ve güncel
    /// yapar; önceki güncel sertifika emekli olur. Yüklenemezse güncel null olur (sertifika sunulmaz) ve false döner.
    /// Nesne dispose edildiyse yüklenen sertifika hemen bırakılır ve false döner.
    /// </summary>
    internal bool Update(AgentIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        var certificate = Load(identity);
        lock (_lock)
        {
            if (!_disposed)
            {
                if (_current is { } previous)
                {
                    _retired.Add(new Retirement(this, previous, _timeProvider));
                }

                Volatile.Write(ref _current, certificate);
                return certificate is not null;
            }
        }

        if (certificate is not null)
        {
            TlsCertificates.Release(certificate);
        }

        return false;
    }

    /// <summary>
    /// Emekli sertifikaları süreleri dolmadan bırakır (oturum bitti: bileşen kanalı yeni el sıkışma yapmaz). Güncel
    /// sertifika değişmez.
    /// </summary>
    internal void ReleaseRetired()
    {
        Retirement[] retired;
        lock (_lock)
        {
            retired = [.. _retired];
            _retired.Clear();
        }

        foreach (var retirement in retired)
        {
            retirement.Release();
        }
    }

    public void Dispose()
    {
        X509Certificate2? current;
        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            current = _current;
            Volatile.Write(ref _current, null);
        }

        ReleaseRetired();
        if (current is not null)
        {
            TlsCertificates.Release(current);
        }
    }

    /// <summary>
    /// Kimliğin sertifikası (<see cref="Pem.TryLoadSingleCertificate"/> kuralıyla) ve özel anahtarıyla TLS'e hazır
    /// sertifika; sertifika okunamazsa ya da anahtar sertifikaya ait değilse null.
    /// </summary>
    internal static X509Certificate2? Load(AgentIdentity identity)
    {
        using var certificate = Pem.TryLoadSingleCertificate(identity.CertificatePem, out var loaded) ? loaded : null;
        if (certificate is null)
        {
            return null;
        }

        using var key = ECDsa.Create();
        X509Certificate2? withKey = null;
        try
        {
            key.ImportPkcs8PrivateKey(identity.PrivateKeyPkcs8, out var read);
            if (read != identity.PrivateKeyPkcs8.Length)
            {
                return null;
            }

            withKey = certificate.CopyWithPrivateKey(key);
            var prepared = TlsCertificates.PrepareForTls(withKey);
            if (!ReferenceEquals(prepared, withKey))
            {
                withKey.Dispose();
            }

            return prepared;
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            // Anahtar bozuk ya da sertifikanın açık anahtarına ait değil (CopyWithPrivateKey ArgumentException verir).
            withKey?.Dispose();
            return null;
        }
    }

    // Emekli sertifikayı listeden çıkarır; çıkaran bırakır (süre dolumu ile oturum sonu yarışırsa bir kez).
    private bool TryRemove(Retirement retirement)
    {
        lock (_lock)
        {
            return _retired.Remove(retirement);
        }
    }

    // Emekli sertifika ve süresi: süre CancellationTokenSource zamanlayıcısıyla ölçülür (istek süreleri gibi; Task.Delay
    // zamanlayıcıları kayıt ve yenileme beklemelerine ayrılmıştır).
    private sealed class Retirement
    {
        private readonly WorkerCredentials _owner;
        private readonly X509Certificate2 _certificate;
        private readonly CancellationTokenSource _expiry;

        internal Retirement(WorkerCredentials owner, X509Certificate2 certificate, TimeProvider timeProvider)
        {
            _owner = owner;
            _certificate = certificate;
            _expiry = new CancellationTokenSource(TlsCertificates.RetirementDelay, timeProvider);
            _expiry.Token.UnsafeRegister(static state => ((Retirement)state!).Expire(), this);
        }

        // Listeden çıkaran çağırır.
        internal void Release()
        {
            _expiry.Dispose();
            TlsCertificates.Release(_certificate);
        }

        private void Expire()
        {
            if (_owner.TryRemove(this))
            {
                Release();
            }
        }
    }
}
