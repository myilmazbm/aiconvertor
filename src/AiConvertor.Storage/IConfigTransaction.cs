namespace AiConvertor.Storage;

/// <summary>
/// Yapılandırma deposunda tek bir işlem (docs/depolama.md "İşlem modeli").
/// </summary>
/// <remarks>
/// <para>
/// <b>Tek yazıcı.</b> Yazma işlemleri birbirini dışlar. Bir yazma işleminde okunan her değer, commit'e kadar başka bir
/// yazma işlemince değiştirilemez. "Say, sonra ekle" ve "oku, sonra yaz" kuralları (audit zinciri, değişken sınırı,
/// ETag, revizyon, sayaç imleci) buna dayanır. SQLite sağlayıcısı bunu süreç içi semafor ve <c>BEGIN IMMEDIATE</c> ile, PostgreSQL
/// sağlayıcısı (1.0) işlem başında <c>pg_advisory_xact_lock</c> ile sağlar.
/// </para>
/// <para>Okuma işlemleri tutarlı bir anlık görüntü görür ve yazmayı beklemez.</para>
/// <para>
/// Commit edilmeden dispose edilen işlem geri alınır. Okuma işleminde yazma metodu, commit ya da dispose sonrasında da
/// her çağrı <see cref="InvalidOperationException"/> fırlatır. Nesne iş parçacığı güvenli değildir.
/// </para>
/// <para>
/// Global kapsamın ortamı boş dizedir (<c>""</c>). kind ve id boş olamaz; revizyon ≥ 1'dir. Sayaç ve imleç
/// metotlarında ortam boş olamaz. İhlal <see cref="ArgumentException"/> (ya da türevi) fırlatır. Zamanlar deponun
/// saatinden alınır, UTC'dir ve mikrosaniyeye kesilir.
/// </para>
/// </remarks>
public interface IConfigTransaction : IAsyncDisposable
{
    /// <summary>Belgeyi döndürür; yoksa null.</summary>
    Task<StoredDocument?> GetDocumentAsync(string kind, string environment, string id, CancellationToken ct);

    /// <summary>
    /// Türün belgelerini döndürür. <paramref name="environment"/> null ise tüm ortamlar. Sıra önce ortam, sonra id'dir;
    /// ikisi de ordinaldir.
    /// </summary>
    Task<IReadOnlyList<StoredDocument>> ListDocumentsAsync(string kind, string? environment, CancellationToken ct);

    /// <summary>Belgeyi sürüm 1 ile ekler. Aynı anahtarda belge varsa false döner.</summary>
    Task<bool> TryInsertDocumentAsync(DocumentWrite write, CancellationToken ct);

    /// <summary>
    /// Belgenin sürümü <paramref name="expectedVersion"/> ise günceller ve yeni sürümü döndürür. Belge yoksa ya da sürüm
    /// farklıysa null döner ve belge değişmez.
    /// </summary>
    Task<long?> TryUpdateDocumentAsync(DocumentWrite write, long expectedVersion, CancellationToken ct);

    /// <summary>
    /// Belgeyi siler. <paramref name="expectedVersion"/> verilmişse yalnız sürüm eşitse siler. Silinmediyse false döner.
    /// </summary>
    Task<bool> TryDeleteDocumentAsync(string kind, string environment, string id, long? expectedVersion, CancellationToken ct);

    /// <summary>Ortamın güncel revizyon numarasını döndürür; hiç revizyon üretilmemişse 0.</summary>
    Task<long> GetRevisionAsync(string environment, CancellationToken ct);

    /// <summary>
    /// Ortamın revizyon numarası <paramref name="expectedRevision"/> ise bir artırır ve yeni değeri döndürür; değilse
    /// null. Beklenen 0 ise sayacı 1 ile başlatır. Beklenen negatifse <see cref="ArgumentOutOfRangeException"/>.
    /// </summary>
    Task<long?> TryAdvanceRevisionAsync(string environment, long expectedRevision, CancellationToken ct);

    /// <summary>
    /// Revizyon kaydını ekler; içerik ve manifest sonra değişmez. (ortam, revizyon) varsa false döner. Oluşturma zamanı
    /// deponun saatidir.
    /// </summary>
    Task<bool> TryInsertRevisionAsync(RevisionWrite write, CancellationToken ct);

    /// <summary>Revizyon kaydını manifest ve içerikle döndürür; yoksa null.</summary>
    Task<RevisionRecord?> GetRevisionRecordAsync(string environment, long revision, CancellationToken ct);

    /// <summary>
    /// <paramref name="minRevision"/> ≤ rev ve (verilmişse) rev &lt; <paramref name="beforeRevision"/> olan revizyonların
    /// özetlerini en yeni önce döndürür; içerik ve manifest okunmaz. <paramref name="minRevision"/> ≥ 1,
    /// <paramref name="beforeRevision"/> null ya da ≥ 1, <paramref name="limit"/> 1–1000 olmalıdır; aksi halde
    /// <see cref="ArgumentOutOfRangeException"/>.
    /// </summary>
    Task<IReadOnlyList<RevisionSummaryRecord>> ListRevisionSummariesAsync(
        string environment, long minRevision, long? beforeRevision, int limit, CancellationToken ct);

    /// <summary>
    /// Revizyon satırını siler; satır yoksa false döner. İçerik ve manifest değişmez; satır yalnız bütünüyle silinir
    /// (FR-12.3). Ortam null, revizyon &lt; 1 olamaz.
    /// </summary>
    Task<bool> DeleteRevisionAsync(string environment, long revision, CancellationToken ct);

    /// <summary>
    /// Revizyonun "asla silme" işaretini (<c>keep</c>, FR-12.4) yazar; satır yoksa false döner. Değer aynıysa da satır
    /// vardır ve true döner. Revizyonun değişen tek alanı budur.
    /// </summary>
    Task<bool> SetRevisionKeepAsync(string environment, long revision, bool keep, CancellationToken ct);

    /// <summary>
    /// Ortamın revizyonlarını sınırlı budar (docs/depolama.md "revisions"). Ortamın bütün enkarnasyonlarındaki satırlar
    /// rev'e göre sıralanır; en yeni <paramref name="retain"/> satır, <c>keep</c> işaretli satırlar ve
    /// <paramref name="protectedRevision"/> aday değildir. Adaylardan en eskileri, en çok <paramref name="maxDelete"/>
    /// tanesi silinir; aday kaldıysa <see cref="RevisionPruneResult.More"/> true'dur. Başka ortam etkilenmez.
    /// <paramref name="retain"/> ≥ 1 ve <paramref name="maxDelete"/> 1–10 000 olmalıdır; aksi halde
    /// <see cref="ArgumentOutOfRangeException"/>.
    /// </summary>
    Task<RevisionPruneResult> PruneRevisionsAsync(
        string environment, int retain, long protectedRevision, int maxDelete, CancellationToken ct);

    /// <summary>
    /// Hash zincirli audit satırı ekler ve sıra numarasını döndürür. Önceki satırın hash'i bu işlemde okunur; zincir tek
    /// yazıcı kuralına dayanır.
    /// </summary>
    Task<long> AppendAuditAsync(AuditEntry entry, CancellationToken ct);

    /// <summary>
    /// Sıra numarası <paramref name="afterSequence"/>'dan büyük audit satırlarını artan sırayla döndürür.
    /// <paramref name="limit"/> 1–1000 olmalıdır.
    /// </summary>
    Task<IReadOnlyList<AuditRecord>> ListAuditAsync(long afterSequence, int limit, CancellationToken ct);

    /// <summary>
    /// Süzgeçlerin hepsini (VE) sağlayan audit satırlarını sıra numarası azalan döndürür (docs/depolama.md "audit").
    /// Null süzgeç uygulanmaz. Metin süzgeçleri ordinal tam eşitliktir; <see cref="AuditQuery.From"/> dahil,
    /// <see cref="AuditQuery.To"/> ve <see cref="AuditQuery.BeforeSequence"/> hariçtir; zamanlar mikrosaniyeye kesilerek
    /// karşılaştırılır. <see cref="AuditQuery.Limit"/> 1–1000 olmalıdır; aksi halde
    /// <see cref="ArgumentOutOfRangeException"/>.
    /// </summary>
    /// <remarks>
    /// Sorgu en çok 10 sn sürer; süre deponun saatiyle ölçülür ve çalışan deyimi de keser. Aşımda
    /// <see cref="StoreQueryTimeoutException"/> fırlatılır ve kısmi sonuç dönmez. Çağıranın iptali
    /// <see cref="OperationCanceledException"/>'dır. Kesme yalnız bu çağrının deyimine uygulanır; işlemin sonraki
    /// çağrıları kesilmez.
    /// </remarks>
    Task<IReadOnlyList<AuditRecord>> QueryAuditAsync(AuditQuery query, CancellationToken ct);

    /// <summary>
    /// Sayaç yazımlarını listedeki sırayla uygular ve sonuçları aynı uzunluk ve sırayla döndürür (docs/depolama.md
    /// "Sayaçlar ve imleçler"). Aynı anahtar listede birden çok kez geçebilir; sonraki yazım öncekinin sonucunu görür.
    /// Boş liste boş sonuç döndürür.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Satır varsa değer <see cref="CounterWrite.Delta"/> kadar artar ve <see cref="long.MaxValue"/>'da doyar (taşmaz),
    /// <c>expires_at</c> eski ve yeni değerin büyüğü
    /// olur, <c>updated_at</c> deponun saatidir; sonuç <c>(yeni değer, false)</c>'tur. Satır yoksa ve bu çağrıda eklenen
    /// satır sayısı <paramref name="maxInserts"/>'ten azsa satır <c>value = Delta</c> ile eklenir; sonuç
    /// <c>(Delta, true)</c>'dur. Aksi halde hiçbir şey yazılmaz; sonuç <c>(null, false)</c>'tur.
    /// </para>
    /// <para>
    /// Bütün liste yazımdan önce denetlenir; ihlal <see cref="ArgumentException"/> (ya da türevi) fırlatır ve hiçbir
    /// yazım yapılmaz. Ortam, kapsam ve tür boş olamaz; bölüm null olamaz, boş dize olabilir; pencere başlangıcı ve
    /// uzunluğu ≥ 0, delta ≥ 1, <c>ExpiresAt</c> ≥ 0, <paramref name="maxInserts"/> ≥ 0'dır.
    /// </para>
    /// </remarks>
    Task<IReadOnlyList<CounterAddResult>> AddCountersAsync(
        IReadOnlyList<CounterWrite> writes, int maxInserts, CancellationToken ct);

    /// <summary>Her anahtarın sayaç değerini aynı uzunluk ve sırayla döndürür; satırı olmayan anahtar için null.</summary>
    Task<IReadOnlyList<long?>> GetCountersAsync(IReadOnlyList<StoredCounterKey> keys, CancellationToken ct);

    /// <summary>Ortamın sayaç satırlarının sayısını döndürür. Ortam boş olamaz.</summary>
    Task<long> CountCountersAsync(string environment, CancellationToken ct);

    /// <summary>
    /// <c>expires_at</c> ≤ <paramref name="nowUnixSeconds"/> olan sayaç satırlarından en çok <paramref name="limit"/>
    /// tanesini siler ve silinen satır sayısını döndürür. Sonuç <paramref name="limit"/>'e eşitse süresi geçmiş satır
    /// kalmış olabilir. <paramref name="limit"/> ≥ 1 olmalıdır; aksi halde <see cref="ArgumentOutOfRangeException"/>.
    /// </summary>
    Task<int> DeleteExpiredCountersAsync(long nowUnixSeconds, int limit, CancellationToken ct);

    /// <summary>
    /// Ortamın sayaçlarını ve imleçlerini siler; silinen sayaç satırı sayısını döndürür. Başka ortam etkilenmez.
    /// </summary>
    Task<int> DeleteEnvironmentCountersAsync(string environment, CancellationToken ct);

    /// <summary>
    /// (ortam, Worker, epoch) için uygulanan son gönderim sırasını döndürür; kayıt yoksa 0. Üç argüman da boş olamaz.
    /// </summary>
    Task<long> GetCounterCursorAsync(string environment, string workerId, string epoch, CancellationToken ct);

    /// <summary>
    /// İmleci ekler ya da günceller; <c>updated_at</c> deponun saatidir. <paramref name="seq"/> ≥ 1 olmalıdır. Monotonluğu
    /// depo değil çağıran (kontrol düzlemi) zorlar.
    /// </summary>
    Task SetCounterCursorAsync(string environment, string workerId, string epoch, long seq, CancellationToken ct);

    /// <summary>
    /// <c>updated_at</c> &lt; <paramref name="updatedBefore"/> olan imleçleri siler ve silinen satır sayısını döndürür.
    /// Karşılaştırma mikrosaniyeye kesilmiş zamanla yapılır.
    /// </summary>
    Task<int> DeleteStaleCounterCursorsAsync(DateTimeOffset updatedBefore, CancellationToken ct);

    /// <summary>
    /// (<paramref name="environment"/>, <paramref name="workerId"/>) çiftinin imleçlerinden en yeni <paramref name="keep"/>
    /// tanesini tutar, gerisini siler ve silinen satır sayısını döndürür. Sıra <c>updated_at</c> azalandır; eşitlikte
    /// epoch ordinal azalandır. Başka Worker'ın ve başka ortamın imleçleri etkilenmez. Ortam ve Worker boş olamaz;
    /// <paramref name="keep"/> ≥ 1 olmalıdır.
    /// </summary>
    Task<int> DeleteOldCounterCursorsAsync(string environment, string workerId, int keep, CancellationToken ct);

    /// <summary>İşlemi commit eder. Başarısız olursa işlem geri alınır; her iki durumda da işlem kapanır.</summary>
    Task CommitAsync(CancellationToken ct);
}
