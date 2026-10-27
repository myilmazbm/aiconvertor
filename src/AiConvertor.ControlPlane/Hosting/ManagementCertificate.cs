using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AiConvertor.Core.Security;

namespace AiConvertor.ControlPlane.Hosting;

/// <summary>
/// HTTPS yönetim dinleyicisinin işletmeci sertifikası (K-025; docs/yonetim-api.md "Dinleyici"): PEM dosyalarından bir kez
/// yüklenmiş ve doğrulanmış yaprak, ara sertifikalar ve çevrimdışı TLS bağlamı. Dosyalar değişince yenisini
/// <see cref="ManagementCertificateSource"/> yükler; eski örnek bir süre sonra dispose edilir. Windows'ta dispose anahtar
/// deposundaki dosyayı da siler (<see cref="TlsCertificates.Release"/>).
/// </summary>
internal sealed class ManagementCertificate : IDisposable
{
    internal const string LoadFailedMessage = "ControlPlane:ManagementCertificate could not be loaded; CertificateFile "
        + "and KeyFile must be readable PEM files with a matching private key.";

    internal const string NotValidNowMessage = "ControlPlane:ManagementCertificate is not valid at the current time.";

    /// <summary>
    /// Yaprağın EKU uzantısı <see cref="CertificateUsages.ServerAuthOid"/> içermiyor ya da bozuk kodlanmış
    /// (<see cref="CertificateUsages.AllowsServerAuth"/>; kural Core'dadır, K-031 (m)).
    /// </summary>
    internal const string ServerAuthMessage =
        "ControlPlane:ManagementCertificate must allow server authentication (serverAuth EKU).";

    internal const string KeyFilePermissionsMessage =
        "ControlPlane:ManagementCertificate:KeyFile must be accessible only by its owner (chmod 600) and owned by the "
        + "service user or root.";

    internal const string WeakAlgorithmMessage = "The management certificate uses a weak key or signature algorithm; "
        + "use an RSA key of at least 2048 bits or an EC key of at least 256 bits signed with SHA-256 or stronger.";

    /// <summary>Anahtar dosyasının en büyük boyutu; en büyük RSA anahtarının PEM'i bunun çok altındadır.</summary>
    internal const int MaxKeyFileBytes = 64 * 1024;

    private ManagementCertificate(X509Certificate2 certificate, X509Certificate2Collection chain,
        SslStreamCertificateContext context, DateTimeOffset notAfter)
    {
        Certificate = certificate;
        Chain = chain;
        Context = context;
        NotAfter = notAfter;
    }

    /// <summary>Yaprak sertifika: özel anahtarlı ve <see cref="TlsCertificates.PrepareForTls"/>'tan geçmiş.</summary>
    public X509Certificate2 Certificate { get; }

    /// <summary>
    /// Sertifika dosyasında yapraktan sonra gelen ara sertifikalar; el sıkışmada yaprakla birlikte gönderilir.
    /// </summary>
    public X509Certificate2Collection Chain { get; }

    /// <summary>
    /// El sıkışmanın bağlamı; çevrimdışı kurulur (<c>offline: true</c>, K-031 (e)): ara sertifika ve OCSP yanıtı ağdan
    /// çekilmez, OCSP zımbalama yapılmaz.
    /// </summary>
    public SslStreamCertificateContext Context { get; }

    /// <summary>Yaprağın bitiş anı (UTC).</summary>
    public DateTimeOffset NotAfter { get; }

    /// <summary>
    /// Sertifikayı ve anahtarı mutlak yollarından yükler ve doğrular (fail-closed). PEM'ler Core'un keystore yükleyicisinin
    /// kurallarıyla okunur (<see cref="ServerCertificateMaterial"/>, K-031 (m)): sertifika dosyası yalnız boşlukla ayrılmış
    /// 1–8 <c>CERTIFICATE</c> bloğudur, ilki yaprak, kalanlar ara sertifikadır; anahtar dosyası yaprağın tek, şifresiz
    /// özel anahtar bloğudur. Yaprağın <paramref name="time"/>'ın şu anında geçerli olması, sunucu kimliğine izin vermesi
    /// (<see cref="CertificateUsages.AllowsServerAuth"/>), dosyadaki hiçbir sertifikanın Core algoritma politikasına göre
    /// zayıf olmaması (<see cref="CertificatePolicy"/>) ve Unix'te anahtar dosyasının yalnız sahibine açık olması gerekir
    /// (<see cref="OwnerOnlyFile"/>).
    /// </summary>
    /// <exception cref="ControlPlaneConfigurationException">
    /// Kurallardan biri sağlanmıyor. Mesaj sabittir; yol, dosya içeriği ve iç istisna taşımaz.
    /// </exception>
    public static ManagementCertificate Load(string certificateFile, string keyFile, TimeProvider time)
    {
        ArgumentException.ThrowIfNullOrEmpty(certificateFile);
        ArgumentException.ThrowIfNullOrEmpty(keyFile);
        ArgumentNullException.ThrowIfNull(time);

        char[] keyPem;
        try
        {
            keyPem = ReadKeyPem(keyFile);
        }
        catch (Exception ex) when (IsReadFailure(ex))
        {
            // İç istisna eklenmez: mesajı dosya yolunu taşır (SB-23).
            throw new ControlPlaneConfigurationException(LoadFailedMessage);
        }

        string certificatePem;
        try
        {
            certificatePem = File.ReadAllText(certificateFile);
        }
        catch (Exception ex) when (IsReadFailure(ex))
        {
            Array.Clear(keyPem);
            throw new ControlPlaneConfigurationException(LoadFailedMessage);
        }

        return FromPem(certificatePem, keyPem, time);
    }

    public void Dispose()
    {
        // Hazırlanmış yaprağın anahtarı Windows'ta dosyadır; bağlantıların kopyaları beklenmeden silinir.
        TlsCertificates.Release(Certificate);
        foreach (var certificate in Chain)
        {
            certificate.Dispose();
        }
    }

    /// <summary>
    /// <see cref="Load"/>'un dosyadan bağımsız kısmı: PEM'leri yükler, doğrular ve TLS'e hazırlar. <paramref name="keyPem"/>
    /// her yolda, dönmeden önce sıfırlanır.
    /// </summary>
    /// <exception cref="ControlPlaneConfigurationException">Kurallardan biri sağlanmıyor.</exception>
    internal static ManagementCertificate FromPem(string certificatePem, char[] keyPem, TimeProvider time)
    {
        X509Certificate2? leaf = null;
        X509Certificate2Collection? chain = null;
        X509Certificate2? prepared = null;
        var loaded = false;
        try
        {
            // Başka etiketli blok, blok dışı metin, 8'den çok sertifika ve eşleşmeyen anahtar burada reddedilir.
            if (!ServerCertificateMaterial.TryLoad(certificatePem, keyPem, out leaf, out chain))
            {
                throw new ControlPlaneConfigurationException(LoadFailedMessage);
            }

            Validate(leaf, chain, time);
            try
            {
                prepared = TlsCertificates.PrepareForTls(leaf);
                var context = SslStreamCertificateContext.Create(prepared, chain, offline: true);
                var result = new ManagementCertificate(prepared, chain, context, CertificateExpiry.NotAfterUtc(prepared));
                loaded = true;
                return result;
            }
            catch (CryptographicException)
            {
                // Windows'ta anahtar PKCS#12'ye aktarılamadı ya da bağlam kurulamadı.
                throw new ControlPlaneConfigurationException(LoadFailedMessage);
            }
        }
        finally
        {
            if (!loaded)
            {
                if (prepared is not null)
                {
                    TlsCertificates.Release(prepared);
                }

                foreach (var certificate in chain ?? [])
                {
                    certificate.Dispose();
                }
            }

            // Windows'ta hazırlanan sertifika yeni bir örnektir; geçici anahtarlı özgün örnek hiçbir yolda kalmaz.
            if (leaf is not null && !ReferenceEquals(leaf, prepared))
            {
                leaf.Dispose();
            }

            Array.Clear(keyPem);
        }
    }

    private static void Validate(X509Certificate2 leaf, X509Certificate2Collection chain, TimeProvider time)
    {
        var now = time.GetUtcNow();
        if (new DateTimeOffset(leaf.NotBefore.ToUniversalTime(), TimeSpan.Zero) > now
            || now >= CertificateExpiry.NotAfterUtc(leaf))
        {
            throw new ControlPlaneConfigurationException(NotValidNowMessage);
        }

        if (!CertificateUsages.AllowsServerAuth(leaf))
        {
            throw new ControlPlaneConfigurationException(ServerAuthMessage);
        }

        // Linux'ta OpenSSL'in güvenlik düzeyi zayıf algoritmalı zincirle her el sıkışmayı düşürürdü; kural iki platformda
        // aynıdır ve ortamların keystore kuralıyla ortaktır (K-031).
        if (CertificatePolicy.UsesWeakAlgorithm(leaf, chain))
        {
            throw new ControlPlaneConfigurationException(WeakAlgorithmMessage);
        }
    }

    private static bool IsReadFailure(Exception ex) =>
        ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException;

    // İzin, okunan tanıtıcıdan denetlenir: yol üzerinden denetlemek denetimle okuma arasında dosya değişimine açık olurdu.
    // İçerik dizide tutulur ve kullanımdan sonra silinir.
    private static char[] ReadKeyPem(string keyFile)
    {
        using var stream = new FileStream(keyFile, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (!OperatingSystem.IsWindows() && !OwnerOnlyFile.IsOwnerOnly(stream.SafeFileHandle))
        {
            throw new ControlPlaneConfigurationException(KeyFilePermissionsMessage);
        }

        // Bir fazla bayt okunur; sınırı aşan dosya yakalanır.
        var bytes = new byte[MaxKeyFileBytes + 1];
        try
        {
            var length = stream.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false);
            if (length > MaxKeyFileBytes)
            {
                throw new ControlPlaneConfigurationException(LoadFailedMessage);
            }

            // UTF-8 BOM metin değildir; sertifika dosyasını okuyan File.ReadAllText de onu atar. Kalan her karakter
            // yükleyicinin "blok dışı metin" kuralına girer.
            var start = bytes.AsSpan(0, length).StartsWith(Encoding.UTF8.Preamble) ? Encoding.UTF8.Preamble.Length : 0;
            var chars = new char[Encoding.UTF8.GetCharCount(bytes, start, length - start)];
            Encoding.UTF8.GetChars(bytes, start, length - start, chars, 0);
            return chars;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }
}
