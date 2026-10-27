using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AiConvertor.Core.Security;

/// <summary>
/// TLS'e verilecek sertifikaların platform hazırlığı, bırakılması ve emeklilik süresi. TLS'e verilen her özel anahtarlı
/// sertifika <see cref="PrepareForTls(X509Certificate2)"/>'ten geçer; hazırlanan sertifika
/// <see cref="Release(X509Certificate2)"/> ile bırakılır. Windows'ta hazırlanan anahtarlar isteğe bağlı bir süreç
/// günlüğüne yazılır (<see cref="EnableKeyJournal"/>, <see cref="RemoveOrphanedKeys(string)"/>).
/// </summary>
public static class TlsCertificates
{
    /// <summary>
    /// Yerine yenisi konan TLS sertifikasının bırakılmasına kadar geçen süre (kontrol düzleminin iç ve yönetim
    /// sertifikaları, Worker istemci sertifikası, Gateway sunucu kimliği). O ana dek başlamış el sıkışmalar bitmiştir.
    /// </summary>
    public static readonly TimeSpan RetirementDelay = TimeSpan.FromMinutes(10);

    // PrepareForTls'in Windows'ta döndürdüğü yeni örnekler. Anahtar dosyası yalnız bu örneklerin Release'inde silinir:
    // aynı anahtara başvuran başka bir örnek (ör. kopya ya da çağıranın kendi yüklediği sertifika) yalnız dispose edilir.
    // Tablo zayıf başvurudur; bırakılmayan örnek GC'yi engellemez.
    private static readonly ConditionalWeakTable<X509Certificate2, object> Prepared = new();
    private static readonly object Registered = new();

    // Süreç anahtar günlüğü: varsayılan kapalıdır; EnableKeyJournal bir kez açar, Core.Tests ExchangeKeyJournal ile değiştirir.
    private static readonly Lock JournalLock = new();
    private static TlsKeyJournal? _journal;

    /// <summary>
    /// Sertifikayı <c>SslStream</c>'e (sunucu ya da istemci sertifikası olarak) verilebilir hale getirir.
    /// </summary>
    /// <remarks>
    /// Windows SChannel geçici anahtarlı (ör. <see cref="CertificateRequest"/> ile bellekte üretilmiş) sertifikayla el
    /// sıkışamaz. Bu yüzden Windows'ta özel anahtarlı sertifika PKCS#12'ye aktarılır ve yeniden yüklenir; yeni bir örnek
    /// döner ve özgün örneğin sahipliği çağıranda kalır. Yeni örneğin anahtarı kullanıcının anahtar deposunda durur; bu
    /// yüzden örnek kayıt altına alınır ve kullanım bitince <see cref="Release(X509Certificate2)"/> ile bırakılmalıdır.
    /// Anahtar günlüğü açıksa (<see cref="EnableKeyJournal"/>) anahtarın sağlayıcısı, kapsamı ve adı günlüğe yazılır;
    /// yazılamaması hazırlığı durdurmaz. Özel anahtarsız sertifikada ve Windows dışında aynı nesne döner, kayıt ve günlük
    /// satırı yoktur. Dönen örneğin anahtarı dışa aktarılamaz; hazırlanmış sertifika yeniden hazırlanmaz.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="certificate"/> null.</exception>
    /// <exception cref="CryptographicException">
    /// Windows'ta anahtar dışa aktarılamıyor (ör. sertifika daha önce hazırlanmış).
    /// </exception>
    public static X509Certificate2 PrepareForTls(X509Certificate2 certificate) =>
        PrepareForTls(certificate, Volatile.Read(ref _journal));

    /// <summary>
    /// <see cref="PrepareForTls(X509Certificate2)"/>'in günlüğü verilen biçimi; null günlükte satır yazılmaz. Core.Tests
    /// kendi geçici dizinli günlüğüyle çağırır (T-M9d-02 Karar 9).
    /// </summary>
    internal static X509Certificate2 PrepareForTls(X509Certificate2 certificate, TlsKeyJournal? journal)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (!OperatingSystem.IsWindows() || !certificate.HasPrivateKey)
        {
            return certificate;
        }

        var pkcs12 = certificate.Export(X509ContentType.Pkcs12);
        try
        {
            var prepared = X509CertificateLoader.LoadPkcs12(pkcs12, password: null, X509KeyStorageFlags.DefaultKeySet);
            Prepared.AddOrUpdate(prepared, Registered);

            // Süreç bırakmadan biterse anahtar depoda kalır; günlükteki satır sonraki başlangıçta silinmesini sağlar.
            if (journal is not null && Locate(prepared) is { } location)
            {
                journal.RecordPrepared(Entry(location));
            }

            return prepared;
        }
        finally
        {
            // Parolasız PKCS#12 özel anahtarı açık taşır.
            CryptographicOperations.ZeroMemory(pkcs12);
        }
    }

    /// <summary>
    /// Sertifikayı bırakır: dispose eder; Windows'ta <see cref="PrepareForTls(X509Certificate2)"/>'in döndürdüğü örnekse
    /// kalıcı anahtarını da adıyla siler.
    /// </summary>
    /// <remarks>
    /// <see cref="PrepareForTls(X509Certificate2)"/>'in eşidir. Windows'ta dispose anahtar dosyasını ancak sertifikanın son
    /// kopyası da bırakılınca siler. Kestrel'in her TLS bağlantısı sunucu sertifikasının bir kopyasını tutar; kesilen
    /// bağlantının kopyası yalnız GC ile bırakılır ve süreç ondan önce biterse dosya kullanıcının anahtar deposunda kalır
    /// (T-M6c-01 teşhisi). Bu yüzden anahtarın yeri (ad, sağlayıcı, makine anahtarı seçeneği) dispose'tan önce okunur ve
    /// anahtar dispose'tan sonra adıyla silinir. Açık bağlantının el sıkışması bitmiştir; dosya silinse de bağlantı sürer ve
    /// geç kalan kopyanın silme denemesi sessizce başarısız olur.
    /// <para>
    /// Silme yalnız <see cref="PrepareForTls(X509Certificate2)"/>'in kayda aldığı örnekte ve bir kez yapılır (6cM2-2):
    /// kalıcı anahtarlı ama hazırlanmamış bir sertifika (ör. hazırlanmış örneğin kopyası ya da depodan yüklenmiş
    /// sertifika) yalnız dispose edilir; anahtarı durur. Geçici anahtarlı ya da anahtarsız sertifikada ve Windows dışında
    /// silinecek dosya yoktur. Dispose edilmiş sertifika ve arada silinmiş anahtar hata sayılmaz: yöntem
    /// <see cref="ArgumentNullException"/> dışında istisna fırlatmaz.
    /// </para>
    /// <para>
    /// Anahtar günlüğü açıksa anahtar artık yoksa günlüğe bırakma satırı yazılır. Silinemeyen anahtar günlükte bırakılmamış
    /// kalır; süreç bittikten sonra <see cref="RemoveOrphanedKeys(string)"/> onu yeniden dener.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="certificate"/> null.</exception>
    public static void Release(X509Certificate2 certificate) => Release(certificate, Volatile.Read(ref _journal));

    /// <summary><see cref="Release(X509Certificate2)"/>'in günlüğü verilen biçimi; null günlükte satır yazılmaz.</summary>
    internal static void Release(X509Certificate2 certificate, TlsKeyJournal? journal)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        // Remove kaydı bir kez bulur: iki bırakma yarışsa da yer yalnız birinde okunur.
        var location = OperatingSystem.IsWindows() && Prepared.Remove(certificate) ? Locate(certificate) : null;
        certificate.Dispose();
        if (location is { } key && OperatingSystem.IsWindows() && (Delete(key) || !Exists(key)))
        {
            journal?.RecordReleased(Entry(key));
        }
    }

    /// <summary>
    /// Windows'ta süreç anahtar günlüğünü açar: bundan sonra <see cref="PrepareForTls(X509Certificate2)"/> ürettiği kalıcı
    /// anahtarı, <see cref="Release(X509Certificate2)"/> silinişini
    /// <c>&lt;dizin&gt;/&lt;pid&gt;-&lt;süreç başlangıcının UTC tick'i&gt;.keys</c> dosyasına yazar. Süreç girişinde, ilk
    /// hazırlamadan önce çağrılır.
    /// </summary>
    /// <remarks>
    /// Varsayılan kapalıdır: çağrılmazsa dosya yazılmaz. Windows dışında etkisizdir. Aynı dizinle ikinci çağrı etkisizdir.
    /// Dizin yoksa ilk satırda oluşturulur. Günlük yazımı en iyi çabadır: yazılamayan satır hazırlığı ve bırakmayı
    /// durdurmaz.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="directory"/> null.</exception>
    /// <exception cref="ArgumentException"><paramref name="directory"/> boş ya da yalnız boşluk.</exception>
    /// <exception cref="InvalidOperationException">Günlük başka bir dizinle açılmış.</exception>
    public static void EnableKeyJournal(string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var normalized = TlsKeyJournal.NormalizeDirectory(directory);
        lock (JournalLock)
        {
            if (_journal is { } current)
            {
                // Windows yolları büyük-küçük harf duyarsızdır.
                if (string.Equals(current.DirectoryPath, normalized, StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }

                throw new InvalidOperationException("The TLS key journal is already enabled with another directory.");
            }

            Volatile.Write(ref _journal, new TlsKeyJournal(normalized, Environment.ProcessId, CurrentProcessStartTicks()));
        }
    }

    /// <summary>
    /// Windows'ta sahibi yaşamayan süreçlerin anahtar günlüklerini işler: günlükte hazırlanıp bırakılmamış anahtarları kendi
    /// sağlayıcı ve kapsamıyla siler, sonra günlük dosyasını siler. Silinen anahtar sayısını döndürür.
    /// </summary>
    /// <remarks>
    /// Sahibi yaşamayan günlük: dosya adındaki PID'li süreç yoktur ya da başlangıç zamanı farklıdır (PID yeniden kullanımı).
    /// Süreç bilgisi okunamıyorsa (ör. erişim reddi) süreç canlı sayılır ve dosyaya dokunulmaz; bu sürecin günlüğüne de
    /// dokunulmaz. Silme yalnız günlükteki adlara uygulanır: günlükte olmayan anahtar ve dosya durur (M6c kullanıcı kararı;
    /// M9d planı ONAY-4). Biçimsiz satır ve kurala uymayan ad atlanır; okunamayan ya da kilitli günlük atlanır; dizin
    /// yoksa 0 döner. Windows dışında 0 döner.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="directory"/> null.</exception>
    /// <exception cref="ArgumentException"><paramref name="directory"/> boş ya da yalnız boşluk.</exception>
    public static int RemoveOrphanedKeys(string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        return OperatingSystem.IsWindows() ? RemoveOrphanedKeys(directory, ProcessStartTicks) : 0;
    }

    /// <summary>
    /// <see cref="RemoveOrphanedKeys(string)"/>'in süreç bilgisi verilen biçimi (Core.Tests). Temsilci PID'li süreç yoksa
    /// null, varsa başlangıcının UTC tick'ini döndürür; okunamıyorsa istisna fırlatır ve süreç canlı sayılır.
    /// </summary>
    internal static int RemoveOrphanedKeys(string directory, Func<int, long?> processStartTicks)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        ArgumentNullException.ThrowIfNull(processStartTicks);
        if (!OperatingSystem.IsWindows())
        {
            return 0;
        }

        return TlsKeyJournal.RemoveOrphans(
            directory, processStartTicks, Environment.ProcessId, CurrentProcessStartTicks(), DeleteJournaled);
    }

    /// <summary>
    /// Süreç günlüğünü <paramref name="journal"/> ile değiştirir ve öncekini döndürür (Core.Tests; paralel olmayan
    /// koleksiyonda, önceki durum geri yüklenerek). Platform ve dizin denetimi yapmaz.
    /// </summary>
    internal static TlsKeyJournal? ExchangeKeyJournal(TlsKeyJournal? journal)
    {
        lock (JournalLock)
        {
            return Interlocked.Exchange(ref _journal, journal);
        }
    }

    // ECDsa ve RSA anahtarları CNG nesnesiyle döner; CngKey kopya tutamaçtır ve burada bırakılır.
    [SupportedOSPlatform("windows")]
    private static KeyLocation? Locate(X509Certificate2 certificate)
    {
        try
        {
            if (!certificate.HasPrivateKey)
            {
                return null;
            }

            using var ecdsa = certificate.GetECDsaPrivateKey();
            using var rsa = ecdsa is null ? certificate.GetRSAPrivateKey() : null;
            using var key = (ecdsa as ECDsaCng)?.Key ?? (rsa as RSACng)?.Key;
            return key is { IsEphemeral: false, KeyName: { } name }
                ? new KeyLocation(name, key.Provider ?? CngProvider.MicrosoftSoftwareKeyStorageProvider,
                    key.IsMachineKey ? CngKeyOpenOptions.MachineKey : CngKeyOpenOptions.None)
                : null;
        }
        catch (CryptographicException)
        {
            // Dispose edilmiş ya da anahtarı okunamayan sertifika: silinecek bir şey bulunamadı.
            return null;
        }
    }

    // true: anahtar bu çağrıda silindi. false: anahtar yoktu ya da silinemedi.
    [SupportedOSPlatform("windows")]
    private static bool Delete(KeyLocation location)
    {
        try
        {
            if (!CngKey.Exists(location.Name, location.Provider, location.Options))
            {
                return false;
            }

            using var key = CngKey.Open(location.Name, location.Provider, location.Options);
            key.Delete();
            return true;
        }
        catch (CryptographicException)
        {
            // Anahtarı dispose zaten sildi, arada silindi ya da sağlayıcı açılamadı.
            return false;
        }
    }

    // Okunamayan durum "var" sayılır: silindiği bilinmeyen anahtar günlükte bırakılmamış kalır.
    [SupportedOSPlatform("windows")]
    private static bool Exists(KeyLocation location)
    {
        try
        {
            return CngKey.Exists(location.Name, location.Provider, location.Options);
        }
        catch (CryptographicException)
        {
            return true;
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool DeleteJournaled(TlsKeyJournalEntry entry) =>
        Delete(new KeyLocation(entry.Name, new CngProvider(entry.Provider),
            entry.MachineKey ? CngKeyOpenOptions.MachineKey : CngKeyOpenOptions.None));

    private static TlsKeyJournalEntry Entry(KeyLocation location) =>
        new(location.Provider.Provider, (location.Options & CngKeyOpenOptions.MachineKey) != 0, location.Name);

    // Süreç yoksa ya da arada bittiyse null. Erişim reddi (Win32Exception) çağırana çıkar: süreç canlı sayılır.
    [SupportedOSPlatform("windows")]
    private static long? ProcessStartTicks(int processId)
    {
        Process process;
        try
        {
            process = Process.GetProcessById(processId);
        }
        catch (ArgumentException)
        {
            return null;
        }

        using (process)
        {
            try
            {
                return process.StartTime.ToUniversalTime().Ticks;
            }
            catch (InvalidOperationException)
            {
                return null;
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static long CurrentProcessStartTicks()
    {
        using var process = Process.GetCurrentProcess();
        return process.StartTime.ToUniversalTime().Ticks;
    }

    private readonly record struct KeyLocation(string Name, CngProvider Provider, CngKeyOpenOptions Options);
}
