namespace AiConvertor.Agent;

/// <summary>
/// Agent'ın olayları. Agent çerçevesizdir (ILogger yok); Host bu sınıftan türeyip olayları loga ve metriklere
/// yazar. Yöntemler sanal ve boş gövdelidir, böylece yeni olay eklemek var olan türevleri bozmaz; ayrıntı ekleyen aşırı
/// yükleme varsayılanında öncekini çağırır. Argümanlar secret, anahtar, sertifika gövdesi ya da token içermez.
/// </summary>
public abstract class AgentEvents
{
    /// <summary>Yerel snapshot açılışta etkinleşti (Applied ya da Unchanged; MR-2).</summary>
    public virtual void LocalSnapshotActivated(string environment, long revision)
    {
    }

    /// <summary>Yerel snapshot'ı etkinleştirici reddetti; <paramref name="code"/> ilk ret kodudur.</summary>
    public virtual void LocalSnapshotRejected(long revision, string code)
    {
    }

    /// <summary>
    /// Yerel durum okunamadı ya da kullanılamadı. <paramref name="reason"/>: <c>agent_key_missing</c>,
    /// <c>identity</c>, <c>snapshot</c>, <c>snapshot_mismatch</c>, <c>identity_set</c> ya da
    /// <c>identity_set_mismatch</c>.
    /// </summary>
    public virtual void LocalStateUnreadable(string reason)
    {
    }

    /// <summary>Kayıt tamamlandı: yeni kimlik saklandı ve eski <c>snapshot.bin</c> silindi.</summary>
    public virtual void Enrolled(string workerId, string environment)
    {
    }

    /// <summary>
    /// Geçerli kimlik yok ve kayıt yapılamıyor (token yok, kimlikteki token yeniden verilmiş, kalıcı ret ya da sertifika
    /// süresi doldu). Senkron ve yenileme çalışmaz; yerel snapshot'la trafik sürer. İşletmeci yeni bir token verir.
    /// </summary>
    public virtual void EnrollmentRequired()
    {
    }

    /// <summary>Kayıt denemesi başarısız; <paramref name="code"/> hata kodudur (ör. <c>transport</c>).</summary>
    public virtual void EnrollmentFailed(string code)
    {
    }

    /// <summary>Worker sertifikası yenilendi; sonraki yeni bağlantılar yeni sertifikayı sunar.</summary>
    public virtual void CertificateRenewed(DateTimeOffset notAfter)
    {
    }

    /// <summary>Sertifika yenileme denemesi başarısız (alarm; MR-15); geri çekilmeyle yeniden denenir.</summary>
    public virtual void CertificateRenewalFailed(string code)
    {
    }

    /// <summary>
    /// Sertifika yenileme denemesi taşıma hatasıyla başarısız (alarm; MR-15, K-035); geri çekilmeyle yeniden denenir.
    /// <paramref name="code"/> <c>transport</c>'tur; <paramref name="reason"/> secret taşımayan alt nedendir:
    /// <c>connect</c>, <c>tls</c>, <c>timeout</c>, <c>reset</c> ya da <c>other</c>. İstisnanın iletisi taşınmaz.
    /// Varsayılan uygulama <see cref="CertificateRenewalFailed(string)"/>'i çağırır: alt nedeni yazmayan türev olayı
    /// önceki biçimiyle alır.
    /// </summary>
    public virtual void CertificateRenewalFailed(string code, string reason) => CertificateRenewalFailed(code);

    /// <summary>Kontrol düzlemi Worker'ı tanımıyor (iptal); senkron ve yenileme durdu, trafik sürer (MR-1).</summary>
    public virtual void WorkerRevoked()
    {
    }

    /// <summary>
    /// Senkron kanalı kuruldu; <paramref name="transport"/> <c>events</c> (HTTP/2 olay akışı) ya da <c>poll</c> (uzun
    /// yoklama). Durum değişiminde bir kez üretilir; normal akış sonundan sonra yeniden bağlanmak durum değişimi değildir.
    /// </summary>
    public virtual void SyncConnected(string transport)
    {
    }

    /// <summary>
    /// Senkron kanalı koptu ya da kurulamadı; geri çekilmeyle yeniden denenir ve trafik etkin revizyonla sürer (MR-1).
    /// <paramref name="reason"/>: <c>transport</c>, <c>server_error</c> ya da <c>http2_unavailable</c>. Durum
    /// değişiminde bir kez üretilir.
    /// </summary>
    public virtual void SyncDisconnected(string reason)
    {
    }

    /// <summary>
    /// Senkronla gelen revizyon etkinleşti. Normalde <c>snapshot.bin</c>'e de yazılmıştır; yazılamadıysa hemen önce
    /// <see cref="LocalStateWriteFailed"/> üretilir.
    /// </summary>
    public virtual void RevisionApplied(long revision)
    {
    }

    /// <summary>
    /// Yerel durum yazılamadı (G/Ç, erişim ya da ana anahtar hatası). <paramref name="reason"/>: <c>snapshot</c>, yani
    /// etkinleşen revizyon <c>snapshot.bin</c>'e yazılamadı. Trafik yeni revizyonla sürer ve önceki dosya değişmez;
    /// ama Agent CP erişilemezken yeniden başlarsa diskteki eski revizyonla açılır (MR-2). <c>identity_set</c>: etkinleşen
    /// kimlik kümesi <c>identity-set.bin</c>'e yazılamadı ya da kayıttan sonra eski küme silinemedi; kural aynıdır.
    /// İşletmeci veri dizinini düzeltmelidir.
    /// </summary>
    public virtual void LocalStateWriteFailed(string reason)
    {
    }

    /// <summary>
    /// Senkronla gelen revizyon reddedildi; önceki revizyon etkin kalır. <paramref name="code"/> rapordaki
    /// <c>rejected_code</c>'dur.
    /// </summary>
    public virtual void RevisionRejected(long revision, string code)
    {
    }

    /// <summary>
    /// Senkron oturumunun döngülerinden biri beklenmeyen bir istisnayla bitti; döngü geri çekilmeyle yeniden başlatılır
    /// (K-026). Diğer döngüler ve trafik sürer. <paramref name="loop"/>: <c>renewal</c>, <c>sync</c>, <c>report</c>,
    /// <c>counters</c> ya da <c>logs</c>. <paramref name="exceptionType"/> döngünün istisnasının türünün tam adıdır;
    /// istisnanın mesajı ve yığını taşınmaz (yol ya da sunucudan gelen metin içerebilir).
    /// </summary>
    public virtual void SessionLoopFaulted(string loop, string exceptionType)
    {
    }

    /// <summary>
    /// Senkronla çekilen kimlik kümesi etkinleşti. Normalde <c>identity-set.bin</c>'e de yazılmıştır; yazılamadıysa hemen
    /// önce <see cref="LocalStateWriteFailed"/> üretilir.
    /// </summary>
    public virtual void IdentitySetApplied(string environment, long generation)
    {
    }

    /// <summary>
    /// Senkronla çekilen kimlik kümesi reddedildi; önceki küme etkin kalır. <paramref name="code"/> rapordaki
    /// <c>rejected_identity_code</c>'dur.
    /// </summary>
    public virtual void IdentitySetRejected(long generation, string code)
    {
    }

    /// <summary>
    /// Kimlik kümesi çekilemedi; önceki küme etkin kalır, revizyon senkronu sürer ve Agent nesli geri çekilmeyle yeniden
    /// dener (FR-10.11). <paramref name="reason"/>: <c>server_error</c>, <c>invalid_etag</c> ya da <c>invalid_body</c>.
    /// </summary>
    public virtual void IdentitySetFetchFailed(long generation, string reason)
    {
    }

    /// <summary>Yerel kimlik kümesi açılışta etkinleşti (Applied ya da Unchanged; MR-2).</summary>
    public virtual void LocalIdentitySetActivated(string environment, long generation)
    {
    }

    /// <summary>Yerel kimlik kümesini etkinleştirici reddetti; <paramref name="code"/> ret kodudur.</summary>
    public virtual void LocalIdentitySetRejected(long generation, string code)
    {
    }
}
