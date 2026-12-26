namespace AiConvertor.Core.Configuration;

/// <summary>
/// Yapılandırma hata kodları. Kodlar tek yerde tutulur (FR-20.8); anlamları docs/snapshot-bicimi.md'dedir.
/// </summary>
public static class ConfigErrorCodes
{
    // --- Okuma (SnapshotSerializer) ---

    /// <summary>Belge katı JSON biçimine ya da snapshot şemasına uymuyor.</summary>
    public const string InvalidJson = "invalid_json";

    /// <summary><c>schema_version</c> yok, sayı değil ya da desteklenmiyor.</summary>
    public const string UnsupportedSchemaVersion = "unsupported_schema_version";

    // --- Doğrulama (SnapshotValidator) ---

    /// <summary>Değer izinli biçimde değil (ör. kimlik karakterleri ya da ad uzunluğu).</summary>
    public const string InvalidValue = "invalid_value";

    /// <summary>Sayı ya da liste uzunluğu izinli aralığın dışında.</summary>
    public const string OutOfRange = "out_of_range";

    /// <summary>Proxy kimliği daha önceki bir proxy'de kullanılmış.</summary>
    public const string DuplicateId = "duplicate_id";

    /// <summary>Taban yolu ya da <c>match=path</c> endpoint yolu yol kurallarına uymuyor.</summary>
    public const string InvalidPath = "invalid_path";

    /// <summary>
    /// Taban yolu ya da kök taban yollu proxy'nin <c>match=path</c> endpoint yolu Worker kimlik uçlarına ayrılmış
    /// <c>/.aiconvertor</c> önekinin altında (<see cref="ReservedPaths"/>).
    /// </summary>
    public const string ReservedPath = "reserved_path";

    /// <summary><c>match=regex</c> endpoint deseni lineer zamanlı motorla derlenemiyor ya da uzunluğu aralık dışında.</summary>
    public const string InvalidRegex = "invalid_regex";

    /// <summary>HTTP metodu izinli kümede değil, büyük harfle yazılmamış ya da tekrar ediyor.</summary>
    public const string InvalidMethod = "invalid_method";

    /// <summary>Hedef URL'si mutlak bir http/https URL'si değil ya da userinfo, sorgu veya fragment içeriyor.</summary>
    public const string InvalidUrl = "invalid_url";

    /// <summary>CIDR metni ayrıştırılamıyor.</summary>
    public const string InvalidCidr = "invalid_cidr";

    /// <summary>Hedef tipi bu sürümde desteklenmiyor (canary, mirror; FR-3 ile 1.x'te).</summary>
    public const string UnsupportedTargetType = "unsupported_target_type";

    /// <summary>Upstream'de primary tipli hedef yok.</summary>
    public const string NoPrimaryTarget = "no_primary_target";

    /// <summary>Proxy türü ortamın protokol ailesiyle uyumsuz (MR-4).</summary>
    public const string IncompatibleProxyType = "incompatible_proxy_type";

    // --- Upstream dayanıklılığı (M3) ---

    /// <summary>
    /// Devre kesici ve pasif sağlık en az iki farklı hedefli, <c>sticky_session</c> en az iki farklı primary hedefli
    /// upstream'de yapılandırılabilir.
    /// </summary>
    public const string InsufficientTargets = "insufficient_targets";

    // --- Politikalar, şablonlar ve değişkenler (M2) ---

    /// <summary>Politika kimliği kapsamında (kök liste ya da proxy ve endpoint'leri) daha önce kullanılmış.</summary>
    public const string DuplicatePolicyId = "duplicate_policy_id";

    /// <summary>Config JSON nesnesi değil (doğrulama) ya da türün şemasına uymuyor (politika fabrikası).</summary>
    public const string InvalidPolicyConfig = "invalid_policy_config";

    /// <summary>Politika türü kayıtlı değil (derleme, Gateway).</summary>
    public const string UnknownPolicyType = "unknown_policy_type";

    /// <summary><c>global_policies</c> öğesi kök <c>policies</c> listesinde tanımlı değil.</summary>
    public const string UnknownGlobalPolicy = "unknown_global_policy";

    /// <summary>
    /// Alan ya da değer şemada tanımlı ama bu sürümde desteklenmiyor: davranışı henüz olmayan snapshot alanı ya da enum
    /// değeri, ör. <c>condition</c> (doğrulama), ya da ayrılmış config değeri, ör. <c>strict</c> (politika fabrikası).
    /// </summary>
    public const string UnsupportedValue = "unsupported_value";

    /// <summary>
    /// <c>client_route</c> başlık ölçütü yasak bir adı anıyor (doğrulama) ya da politika, gateway'in yönettiği bir
    /// başlığı değiştirmeye çalışıyor (politika fabrikası).
    /// </summary>
    public const string ForbiddenHeader = "forbidden_header";

    /// <summary>Hata şablonunun sözdizimi geçersiz (doğrulama).</summary>
    public const string InvalidTemplate = "invalid_template";

    /// <summary>Değişken adı ad kuralına uymuyor (doğrulama ve değişken çözümü).</summary>
    public const string InvalidVariable = "invalid_variable";

    /// <summary>
    /// <c>${VAR}</c> başvurusu tanımlı olmayan bir değişkene yapılıyor (değişken çözümü) ya da
    /// <c>sticky_session.signing_key</c>'in andığı değişken tanımlı değil (imza anahtarı denetimi).
    /// </summary>
    public const string UndefinedVariable = "undefined_variable";

    // --- TLS malzemesi ve secret başvuruları (M6b) ---

    /// <summary>
    /// Sertifika ya da paket okunamıyor, sayı sınırını aşıyor ya da zayıf algoritma taşıyor; sunucu sertifikasının
    /// yaprağı serverAuth'suz EKU taşıyor; ya da özel anahtar zincirin yaprağıyla eşleşmiyor (doğrulama, TLS malzemesi).
    /// </summary>
    public const string InvalidCertificate = "invalid_certificate";

    /// <summary><c>server_certificate</c> ortamda tanımlı olmayan bir keystore'u anıyor (doğrulama).</summary>
    public const string UnknownKeystore = "unknown_keystore";

    /// <summary>
    /// Upstream'in ya da politika config'inin <c>truststore</c> alanı ortamda tanımlı olmayan bir truststore'u anıyor
    /// (doğrulama).
    /// </summary>
    public const string UnknownTruststore = "unknown_truststore";

    /// <summary>
    /// Secret başvurusu (keystore <c>private_key</c>, politika <c>client_secret</c>, <c>sticky_session.signing_key</c>)
    /// secret olmayan bir değişkeni anıyor (kontrol düzleminin dağıtım denetimi; Core üretmez).
    /// </summary>
    public const string SecretRequired = "secret_required";

    /// <summary>
    /// Keystore zincirindeki bir sertifika (yaprak ya da ara) dağıtım anında geçerlilik aralığının dışında; truststore
    /// denetlenmez (kontrol düzleminin dağıtım denetimi; Core üretmez).
    /// </summary>
    public const string CertificateNotValidNow = "certificate_not_valid_now";

    /// <summary>
    /// <c>proxy-key</c> politikalı proxy'nin hedef ortamda anahtarı yok (kontrol düzleminin dağıtım denetimi, K-034 (j);
    /// Core üretmez).
    /// </summary>
    public const string ProxyKeyRequired = "proxy_key_required";

    /// <summary>
    /// Keystore taşıyan snapshot dosyası Unix'te grup ya da diğer kullanıcılara açık (bağımsız gateway'in dosya kaynağı;
    /// Core üretmez).
    /// </summary>
    public const string SnapshotFilePermissions = "snapshot_file_permissions";

    // --- Dosya kaynağı (bağımsız gateway) ---

    /// <summary>Snapshot dosyası boyut sınırını aşıyor; içerik okunmaz.</summary>
    public const string SnapshotTooLarge = "snapshot_too_large";

    /// <summary>Snapshot dosyası okunamadı (G/Ç ya da erişim hatası); sonraki denemede yeniden okunur.</summary>
    public const string SnapshotUnreadable = "snapshot_unreadable";

    /// <summary>
    /// Doğrulanmış snapshot derlenemedi: politika fabrikası doğrulamada ya da kurulumda hata verdi ya da beklenmeyen bir
    /// hata oluştu.
    /// </summary>
    public const string SnapshotCompileFailed = "snapshot_compile_failed";
}
