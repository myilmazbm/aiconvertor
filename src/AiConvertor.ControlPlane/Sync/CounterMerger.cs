using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Runtime.CompilerServices;
using System.Threading.Channels;
using AiConvertor.ControlPlane.Hosting;
using AiConvertor.ControlPlane.Security;
using AiConvertor.Core.Sync;
using AiConvertor.Storage;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Sync;

/// <summary>
/// Worker sayaç gönderimlerinin kalıcı birleştiricisi (docs/senkron-protokolu.md "Sayaç birleştirme", K-024). Gönderimler
/// bir kuyruğa yazılır; tek tüketici döngüsü (barındırılan servis) onları grup commit'le, tek yazıcılı yazma işlemlerinde
/// depoya yazar ve her gönderimin onayını commit'ten sonra verir. Doğru kaynak depodur: bellek içi toplam tutulmaz.
/// </summary>
/// <remarks>
/// <para>
/// Bölüm depoya <see cref="CounterPartitionKey"/> özetiyle yazılır ve toplamlar özetle okunur; özet istek iş parçacığında,
/// <see cref="MergeAsync"/>'te hesaplanır, tek yazıcı kilidinin altında değil. Onay istekteki ham bölümü taşır (K-027).
/// </para>
/// <para>
/// Bir işlemde rapor başına: önce Worker'ın kayıt defteri belgesi aranır; yoksa (Worker yetkilendirmeden sonra iptal
/// edildi) rapor yazılmaz, onaylanmaz ve <see cref="WorkerUnknownReason"/> ile ret sayılır. Sonra imleç okunur. seq ≤
/// imleç ise rapor tekrardır, yazılmaz ve yalnız toplamlar okunur. Aksi halde zamana bağlı kuralı sağlayan girişler ortam
/// tavanından kalan ekleme hakkıyla tek çağrıda yazılır ve imleç seq olur. Budama en az <see cref="PruneInterval"/>'da
/// bir, grubun işleminde yapılır ve en çok <see cref="MaxPrunedCountersPerBatch"/> sayaç satırı siler; sınır dolarsa
/// sonraki grup aralığı beklemeden budamayı sürdürür.
/// </para>
/// <para>
/// Grup hatasında işlem geri alınır; raporlar tek tek, her biri kendi işleminde yeniden denenir ve yalnız yine başarısız
/// olanın sonucu null olur. Döngü uygulama durmaya başlayınca
/// (<see cref="IHostApplicationLifetime.ApplicationStopping"/>) ya da servis durdurulunca biter; kuyruktaki gönderimler
/// null alır, sonraki çağrılar null döner ve <see cref="BackgroundService.StopAsync"/> döngünün bitmesini bekler.
/// </para>
/// <para>
/// Sınırlar (MR-15): bir (ortam, Worker) çiftinin aynı anda en çok bir işlenen isteği (<see cref="TryReserve"/> ile
/// <see cref="Release"/> arası, gövde okuması dahil) ve kuyrukta ya da yazımda en çok bir gönderimi vardır; kuyruktaki
/// girişlerin toplamı en çok <see cref="MaxQueuedEntries"/>'dir; işleme alınmamış iptal edilmiş gönderim yazılmaz; çift
/// başına en çok <see cref="MaxCursorsPerWorker"/> imleç saklanır. Sınırı aşan gönderim kuyruğa girmez ve null alır.
/// </para>
/// </remarks>
internal sealed partial class CounterMerger : BackgroundService
{
    public const string BatchesName = "aiconvertor.controlplane.counters.batches";
    public const string SkippedEntriesName = "aiconvertor.controlplane.counters.skipped_entries";
    public const string WriteFailuresName = "aiconvertor.controlplane.counters.write_failures";
    public const string RefusedName = "aiconvertor.controlplane.counters.refused";
    public const string ResultTag = "result";
    public const string ReasonTag = "reason";
    public const string AppliedResult = "applied";
    public const string DuplicateResult = "duplicate";
    public const string CapacityReason = "capacity";
    public const string NotApplicableReason = "not_applicable";
    public const string BusyReason = "busy";
    public const string QueueFullReason = "queue_full";
    public const string WorkerUnknownReason = "worker_unknown";

    /// <summary>Ortam başına en çok sayaç satırı.</summary>
    public const int MaxCountersPerEnvironment = 200_000;

    /// <summary>Kuyruktaki (henüz bir işleme alınmamış) gönderimlerin en çok giriş toplamı.</summary>
    public const int MaxQueuedEntries = 100_000;

    /// <summary>(ortam, Worker) başına saklanan en çok imleç; yeni epoch'un ilk yazımında en eskiler silinir.</summary>
    public const int MaxCursorsPerWorker = 4;

    /// <summary>Bir yazma işlemine alınan en çok rapor.</summary>
    internal const int MaxReportsPerBatch = 64;

    /// <summary>Bir yazma işlemine alınan en çok giriş; ilk rapor sınırı tek başına aşsa da alınır.</summary>
    internal const int MaxEntriesPerBatch = 5_000;

    /// <summary>Bir budamanın sildiği en çok sayaç satırı (5b2M-2); tek yazıcı kilidi sınırlı süre tutulur.</summary>
    internal const int MaxPrunedCountersPerBatch = 5_000;

    /// <summary>İki budama arasındaki en kısa süre; önceki budama sınırı doldurduysa beklenmez.</summary>
    internal static readonly TimeSpan PruneInterval = TimeSpan.FromSeconds(60);

    /// <summary>Bundan eski aralık kayıtları silinir.</summary>
    internal static readonly TimeSpan ReservationLifetime = TimeSpan.FromMinutes(1);

    /// <summary>İki yazım hatası Warning'i arasındaki en kısa süre.</summary>
    internal static readonly TimeSpan FailureLogInterval = TimeSpan.FromSeconds(60);

    /// <summary>İki kuyruk dolu Warning'i arasındaki en kısa süre.</summary>
    internal static readonly TimeSpan QueueFullLogInterval = TimeSpan.FromSeconds(60);

    private static readonly Task<CounterAck?> NotAcknowledged = Task.FromResult<CounterAck?>(null);

    private readonly IConfigStore _store;
    private readonly CounterPartitionKey _partitionKey;
    private readonly TimeProvider _time;
    private readonly IHostApplicationLifetime _lifetime;
    private readonly ILogger<CounterMerger> _logger;
    private readonly long _maxCounters;
    private readonly long _maxQueuedEntries;
    private readonly Counter<long> _batches;
    private readonly Counter<long> _skipped;
    private readonly Counter<long> _failures;
    private readonly Counter<long> _refused;

    // Kanal sınırsız kalır; sınır giriş sayacıyla uygulanır (gönderimlerin boyu farklıdır).
    private readonly Channel<Pending> _queue = Channel.CreateUnbounded<Pending>();
    private readonly ConcurrentDictionary<(string Environment, string WorkerId), DateTimeOffset> _reservations = new();
    private readonly ConcurrentDictionary<(string Environment, string WorkerId), byte> _busy = new();

    // İşlenen counters isteği; en çok eşzamanlı işlenen istek, yani en çok kayıtlı Worker sayısı kadar büyür.
    private readonly ConcurrentDictionary<(string Environment, string WorkerId), byte> _requests = new();
    private readonly ConcurrentDictionary<string, long> _counts = new(StringComparer.Ordinal);

    // Ortam başına nesil: Forget artırır, yazım yolu önbelleği yalnız nesil değişmediyse günceller. Girdi silinmez;
    // silinseydi nesil sıfırlanır ve eski bir okuma yeniden geçerli görünürdü. Ortam adı sayısıyla sınırlıdır.
    private readonly ConcurrentDictionary<string, StrongBox<long>> _generations = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, bool> _capacityLogged = new(StringComparer.Ordinal);
    private readonly Action<Pending> _clearBusy;
    private long _reservationsPrunedTicks;
    private long _queuedEntries;
    private long _queueFullLoggedTicks;

    // Yalnız tüketici döngüsü yazar ve okur.
    private DateTimeOffset? _lastPrune;
    private bool _pruneBacklog;
    private DateTimeOffset? _lastFailureLog;
    private long _suppressedFailures;

    public CounterMerger(IConfigStore store, CounterPartitionKey partitionKey, TimeProvider time,
        IHostApplicationLifetime lifetime, IMeterFactory meterFactory, ILogger<CounterMerger> logger)
        : this(store, partitionKey, time, lifetime, meterFactory, logger, MaxCountersPerEnvironment)
    {
    }

    /// <summary>Ortam tavanı ve kuyruk sınırı verilir (testler).</summary>
    internal CounterMerger(IConfigStore store, CounterPartitionKey partitionKey, TimeProvider time,
        IHostApplicationLifetime lifetime, IMeterFactory meterFactory, ILogger<CounterMerger> logger,
        int maxCountersPerEnvironment, int maxQueuedEntries = MaxQueuedEntries)
    {
        ArgumentNullException.ThrowIfNull(partitionKey);
        ArgumentNullException.ThrowIfNull(meterFactory);
        ArgumentOutOfRangeException.ThrowIfNegative(maxCountersPerEnvironment);
        ArgumentOutOfRangeException.ThrowIfNegative(maxQueuedEntries);
        _store = store;
        _partitionKey = partitionKey;
        _time = time;
        _lifetime = lifetime;
        _logger = logger;
        _maxCounters = maxCountersPerEnvironment;
        _maxQueuedEntries = maxQueuedEntries;
        _clearBusy = pending => _busy.TryRemove((pending.Environment, pending.WorkerId), out _);
        var meter = meterFactory.Create(ControlPlaneMeter.Name);
        _batches = meter.CreateCounter<long>(BatchesName, "{report}",
            "Counter reports committed by the control plane, by result (applied or duplicate).");
        _skipped = meter.CreateCounter<long>(SkippedEntriesName, "{entry}",
            "Counter entries not written, by reason (capacity or not_applicable).");
        _failures = meter.CreateCounter<long>(WriteFailuresName, "{transaction}",
            "Counter write transactions that failed and were rolled back.");
        _refused = meter.CreateCounter<long>(RefusedName, "{report}",
            "Counter reports refused, by reason (busy, queue_full or worker_unknown).");
    }

    /// <summary>Kuyruktaki, henüz bir işleme alınmamış gönderim sayısı. Yalnız testler.</summary>
    internal int QueueLength => _queue.Reader.Count;

    /// <summary>Kuyruktaki, henüz bir işleme alınmamış gönderimlerin giriş toplamı. Yalnız testler.</summary>
    internal long QueuedEntries => Interlocked.Read(ref _queuedEntries);

    /// <summary>(ortam, Worker)'ın kuyrukta ya da yazımda bir gönderimi varsa true. Yalnız testler.</summary>
    internal bool IsBusy(string environment, string workerId) => _busy.ContainsKey((environment, workerId));

    /// <summary>(ortam, Worker)'ın işlenen bir counters isteği varsa true. Yalnız testler.</summary>
    internal bool IsReserved(string environment, string workerId) => _requests.ContainsKey((environment, workerId));

    /// <summary>
    /// Yalnız testler: <see cref="TryReserve"/>'ün ilk meşguliyet denetiminden sonra, işaret alınmadan önce (ortam, Worker)
    /// ile çağrılır. İkinci meşguliyet denetiminin kapattığı yarışı sıralar; üretimde null'dır.
    /// </summary>
    internal Action<string, string>? AfterFirstBusyCheck { get; set; }

    /// <summary>
    /// (ortam, Worker)'ın önceki gönderimi henüz tamamlanmadıysa, işlenen başka bir counters isteği varsa ya da son kabul
    /// anından bu yana <see cref="SyncProtocol.CounterMergeMinInterval"/> geçmediyse false döner; bu durumlarda kabul anı
    /// değişmez ve işaret kalmaz. Aksi halde anı <paramref name="now"/> yapar, işlenen istek işaretini kurar ve true döner;
    /// işareti çağıran <see cref="Release"/> ile kaldırır.
    /// </summary>
    public bool TryReserve(string environment, string workerId, DateTimeOffset now)
    {
        var key = (environment, workerId);

        // Önceki gönderimi yazılmamış Worker'ın yeni gövdesi okunmaz; aralık kaydı değişmez. İşlenen başka bir istek
        // varken (gövdesi hâlâ yükleniyor olabilir) ikinci gövde de okunmaz: Worker başına en çok bir tampon (K-023).
        if (_busy.ContainsKey(key))
        {
            return false;
        }

        AfterFirstBusyCheck?.Invoke(environment, workerId);
        if (!_requests.TryAdd(key, 0))
        {
            return false;
        }

        // Meşguliyet yeniden denetlenir: ilk denetimden sonra önceki istek gönderimini kuyruğa yazıp iptalle işaretini
        // kaldırmış olabilir. İşaret alındıktan sonra uçta meşguliyeti yalnız bu istek kurar.
        if (_busy.ContainsKey(key) || !TryAccept(key, now))
        {
            _requests.TryRemove(key, out _);
            return false;
        }

        return true;
    }

    /// <summary>
    /// <see cref="TryReserve"/>'ün kurduğu işlenen istek işaretini kaldırır. Uç, <see cref="TryReserve"/> true döndükten
    /// sonraki her yolda (onay, 400, 413, 500, istemci iptali, istisna) bir kez çağırır. İşaret yoksa etkisizdir.
    /// </summary>
    public void Release(string environment, string workerId) => _requests.TryRemove((environment, workerId), out _);

    // Aralık kuralı: son kabul anından bu yana en az CounterMergeMinInterval geçtiyse anı now yapar.
    private bool TryAccept((string Environment, string WorkerId) key, DateTimeOffset now)
    {
        PruneReservations(now);
        while (true)
        {
            if (!_reservations.TryGetValue(key, out var last))
            {
                if (_reservations.TryAdd(key, now))
                {
                    return true;
                }

                continue;
            }

            // Geri giden duvar saati Worker'ı saat yetişene dek dışarıda bırakmasın: gelecekteki an aralık sayılmaz.
            var elapsed = now - last;
            if (elapsed >= TimeSpan.Zero && elapsed < SyncProtocol.CounterMergeMinInterval)
            {
                return false;
            }

            if (_reservations.TryUpdate(key, now, last))
            {
                return true;
            }
        }
    }

    /// <summary>
    /// Gönderimi kuyruğa yazar ve commit edilmiş onayı döndürür. Yazım başarısızsa, kapanıştaysa, (ortam, Worker)'ın önceki
    /// gönderimi henüz tamamlanmadıysa, kuyruk doluysa ya da Worker'ın kayıt defteri belgesi yazma işleminde yoksa (iptal)
    /// null döner. İptal beklemeyi bitirir; gönderim henüz bir işleme alınmadıysa yazılmadan atılır, alındıysa yine yazılır
    /// (Worker yineler, imleç tekrarı ayıklar). Bölüm özetleri burada, çağıranın iş parçacığında hesaplanır.
    /// </summary>
    /// <exception cref="ArgumentException">Rapordaki bir anahtar iç protokolün sınırlarını aşıyor (geçerli raporda olmaz).</exception>
    public Task<CounterAck?> MergeAsync(string environment, string workerId, CounterReport report, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(report);
        if (_lifetime.ApplicationStopping.IsCancellationRequested)
        {
            return NotAcknowledged;
        }

        // HMAC tek yazıcı kilidinin altında hesaplanmaz (K-027); hata hiçbir işaret ve sayaç kurulmadan fırlar.
        var partitions = Pseudonymize(environment, report.Entries);

        // Uç, aynı Worker'ın ikinci isteğini TryReserve'de durdurur; bu denetim doğrudan çağıranlar içindir.
        var key = (environment, workerId);
        if (!_busy.TryAdd(key, 0))
        {
            _refused.Add(1, new KeyValuePair<string, object?>(ReasonTag, BusyReason));
            return NotAcknowledged;
        }

        var entries = report.Entries.Count;
        if (Interlocked.Add(ref _queuedEntries, entries) > _maxQueuedEntries)
        {
            Interlocked.Add(ref _queuedEntries, -entries);
            _busy.TryRemove(key, out _);
            _refused.Add(1, new KeyValuePair<string, object?>(ReasonTag, QueueFullReason));
            RecordQueueFull();
            return NotAcknowledged;
        }

        var pending = new Pending(environment, workerId, report, partitions, ct, _clearBusy);
        if (_queue.Writer.TryWrite(pending))
        {
            return pending.Completion.WaitAsync(ct);
        }

        // Kapanışta kanal kapanmıştır; gönderim kuyruğa girmedi.
        Interlocked.Add(ref _queuedEntries, -entries);
        pending.Complete(null);
        return NotAcknowledged;
    }

    /// <summary>
    /// Ortamın sayaç sayısı önbelleğini, tavan logu durumunu ve aralık kayıtlarını atar (ortam silindikten sonra). İşlenen
    /// istek işaretlerine dokunmaz: onların sahibi uçuştaki işleyicilerdir ve <see cref="Release"/> ile kaldırırlar.
    /// </summary>
    /// <remarks>
    /// Önce ortamın nesli artar, sonra önbellek girişi silinir. Silmeden önce başlamış bir yazım commit'ten sonra nesli
    /// değişmiş bulur ve eski sayıyı önbelleğe bırakmaz; yeniden oluşturulan ortamın tavanı depodan sayılır.
    /// </remarks>
    public void Forget(string environment)
    {
        Interlocked.Increment(ref Generation(environment).Value);
        _counts.TryRemove(environment, out _);
        _capacityLogged.TryRemove(environment, out _);
        foreach (var reservation in _reservations)
        {
            if (string.Equals(reservation.Key.Environment, environment, StringComparison.Ordinal))
            {
                _reservations.TryRemove(reservation);
            }
        }
    }

    // Tarama dakikada en çok bir kezdir; kayıtlar yalnız yönlendiricinin doğruladığı Worker'lardandır, bellek etkin
    // Worker sayısıyla büyür.
    private void PruneReservations(DateTimeOffset now)
    {
        var last = Interlocked.Read(ref _reservationsPrunedTicks);
        if (now.UtcTicks - last < ReservationLifetime.Ticks
            || Interlocked.CompareExchange(ref _reservationsPrunedTicks, now.UtcTicks, last) != last)
        {
            return;
        }

        foreach (var reservation in _reservations)
        {
            if (now - reservation.Value > ReservationLifetime)
            {
                _reservations.TryRemove(reservation);
            }
        }
    }

    /// <summary>
    /// Tüketici döngüsü. Servis durdurulunca ya da uygulama durmaya başlayınca biter; işlemdeki grup iptal edilir (yazım
    /// geri alınır), kuyruk kapatılır ve kalan gönderimler null alır. Beklenmeyen hata döngüyü bitirmez.
    /// </summary>
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Uygulama durmaya başlayınca yeni gönderim kabul edilmez (MergeAsync); döngü de aynı anda biter ki kuyruktakiler
        // Kestrel'in boşaltma süresince beklemesin.
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken, _lifetime.ApplicationStopping);
        var stopping = linked.Token;
        try
        {
            while (await _queue.Reader.WaitToReadAsync(stopping))
            {
                try
                {
                    // Okunanların hepsi iptal edilmişse yazma işlemi açılmaz.
                    if (TakeBatch() is { Count: > 0 } batch)
                    {
                        await ProcessAsync(batch, stopping);
                    }
                }
                catch (Exception ex) when (!stopping.IsCancellationRequested)
                {
                    // Beklenmeyen bir hata döngüyü bitirmesin; aksi halde sonraki her gönderim yeniden başlatmaya dek
                    // null alırdı. Grubun gönderimleri ProcessAsync'te null almıştır.
                    RecordFailure(ex);
                }
            }
        }
        catch (Exception) when (stopping.IsCancellationRequested)
        {
            // Kapanış; kuyruk aşağıda kapatılır ve boşaltılır.
        }
        finally
        {
            // Önce kapatılır: kapanışla yarışan bir yazım kuyrukta tamamlanmadan kalmasın.
            _queue.Writer.TryComplete();
            while (_queue.Reader.TryRead(out var pending))
            {
                Interlocked.Add(ref _queuedEntries, -pending.Report.Entries.Count);
                pending.Complete(null);
            }
        }
    }

    // Tek okuyucu: TryPeek'in gördüğü öğeyi TryRead alır.
    private List<Pending> TakeBatch()
    {
        var batch = new List<Pending>();
        var entries = 0;
        while (batch.Count < MaxReportsPerBatch && _queue.Reader.TryPeek(out var next))
        {
            // İptal edilmiş öğe gruba girmeyeceği için giriş sınırına sayılmaz.
            if (batch.Count > 0 && !next.Aborted.IsCancellationRequested
                && entries + next.Report.Entries.Count > MaxEntriesPerBatch)
            {
                break;
            }

            if (!_queue.Reader.TryRead(out next))
            {
                break;
            }

            var count = next.Report.Entries.Count;
            Interlocked.Add(ref _queuedEntries, -count);

            // İstemci gitti ve yazım başlamadı: yazılmadan atılır; Worker aynı seq'le yineler.
            if (next.Aborted.IsCancellationRequested)
            {
                next.Complete(null);
                continue;
            }

            batch.Add(next);
            entries += count;
        }

        return batch;
    }

    private async Task ProcessAsync(List<Pending> batch, CancellationToken ct)
    {
        try
        {
            var now = _time.GetUtcNow();

            // An deneme anıdır: budamada kalıcı bir hata her grubu bölmesin, en çok dakikada bir denensin.
            var prune = _pruneBacklog || _lastPrune is not { } last || now - last >= PruneInterval;
            if (prune)
            {
                _lastPrune = now;
                _pruneBacklog = false;
            }

            if (await TryWriteAsync(batch, now, prune, ct) || batch.Count == 1)
            {
                return;
            }

            // Zehirli bir gönderim diğer Worker'ların onayını engellemesin (Mİ-15, SB-26).
            foreach (var pending in batch)
            {
                await TryWriteAsync([pending], now, prune: false, ct);
            }
        }
        finally
        {
            // Onaylanmamış her gönderim null alır; tamamlanmış görev değişmez.
            foreach (var pending in batch)
            {
                pending.Complete(null);
            }
        }
    }

    // Commit edilirse gönderimleri onaylar ve true döner; hata yazım hatası olarak sayılır. Kapanış iptali fırlar.
    private async Task<bool> TryWriteAsync(IReadOnlyList<Pending> batch, DateTimeOffset now, bool prune,
        CancellationToken ct)
    {
        var outcomes = new Outcome[batch.Count];

        // Sayılar önbelleğe yalnız commit'ten sonra ve ortamın nesli işlemin başından beri değişmediyse yazılır: geri
        // alınan işlemin eklemeleri de, yazım sürerken silinen ortamın eski sayısı da önbelleği bozmaz.
        var counts = new Dictionary<string, long>(StringComparer.Ordinal);
        var generations = new Dictionary<string, long>(StringComparer.Ordinal);
        var pruned = 0;
        foreach (var pending in batch)
        {
            generations.TryAdd(pending.Environment, Volatile.Read(ref Generation(pending.Environment).Value));
        }

        try
        {
            await using var transaction = await _store.BeginAsync(StoreAccess.Write, ct);
            for (var i = 0; i < batch.Count; i++)
            {
                outcomes[i] = await ApplyAsync(transaction, batch[i], now, counts, ct);
            }

            if (prune)
            {
                pruned = await transaction.DeleteExpiredCountersAsync(now.ToUnixTimeSeconds(),
                    MaxPrunedCountersPerBatch, ct);
                await transaction.DeleteStaleCounterCursorsAsync(now - SyncProtocol.CounterCursorRetention, ct);
            }

            await transaction.CommitAsync(ct);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            RecordFailure(ex);
            return false;
        }

        if (prune)
        {
            _counts.Clear();

            // Sınır dolduysa süresi geçmiş satır kalmış olabilir; sonraki grup da budar. Başarısız budama sürmez: kalıcı
            // bir hata her grubu bölmesin diye aralık kuralına döner.
            _pruneBacklog = pruned == MaxPrunedCountersPerBatch;
        }
        else
        {
            foreach (var (environment, count) in counts)
            {
                UpdateCount(environment, count, generations[environment]);
            }
        }

        for (var i = 0; i < batch.Count; i++)
        {
            Record(batch[i].Environment, outcomes[i]);
            batch[i].Complete(outcomes[i].Ack);
        }

        return true;
    }

    private async Task<Outcome> ApplyAsync(IConfigTransaction transaction, Pending pending, DateTimeOffset now,
        Dictionary<string, long> counts, CancellationToken ct)
    {
        var (environment, workerId, report) = (pending.Environment, pending.WorkerId, pending.Report);

        // Yetki yönlendiricide ayrı bir okuma işleminde verildi; gövde yüklenirken ya da gönderim kuyruktayken Worker
        // iptal edilip ortamı silinmiş olabilir. Denetim yazımla aynı işlemdedir: tek yazıcı onu iptal ve ortam silmeyle
        // atomik kılar, silinen ortamın adına satır ya da imleç kalmaz (MR-4, K-021). Tekrar yolu da toplam döndürmez.
        if (!await WorkerRegistry.IsRegisteredAsync(transaction, environment, workerId, ct))
        {
            return new Outcome(null, Duplicate: false, 0, 0, WorkerUnknown: true);
        }

        var cursor = await transaction.GetCounterCursorAsync(environment, workerId, report.Epoch, ct);

        // Tekrarda da yalnız uygulanabilir girişlerin toplamı döner: ilk yanıtta atlanan giriş tekrarda listelenmez.
        // Depo anahtarı özetli bölümle kurulur; onay ham girişten yazılır.
        var entries = new List<CounterDelta>(report.Entries.Count);
        var keys = new List<StoredCounterKey>(report.Entries.Count);
        for (var i = 0; i < report.Entries.Count; i++)
        {
            var entry = report.Entries[i];
            if (CounterReportRules.IsApplicable(entry, now))
            {
                entries.Add(entry);
                keys.Add(new StoredCounterKey(environment, entry.Scope, pending.Partitions[i], entry.Kind,
                    entry.WindowStart, entry.WindowSeconds));
            }
        }

        if (report.Seq <= cursor)
        {
            var stored = await transaction.GetCountersAsync(keys, ct);
            return new Outcome(Ack(report.Epoch, cursor, entries, stored), Duplicate: true, 0, 0);
        }

        var values = new long?[entries.Count];
        var capacity = 0;
        if (entries.Count > 0)
        {
            var writes = new CounterWrite[entries.Count];
            for (var i = 0; i < writes.Length; i++)
            {
                writes[i] = new CounterWrite(keys[i], entries[i].Delta, entries[i].ExpiresAt);
            }

            var count = await CountAsync(transaction, environment, counts, ct);
            var results = await transaction.AddCountersAsync(writes,
                (int)Math.Clamp(_maxCounters - count, 0, int.MaxValue), ct);
            for (var i = 0; i < results.Count; i++)
            {
                values[i] = results[i].Value;
                count += results[i].Inserted ? 1 : 0;
                capacity += results[i].Value is null ? 1 : 0;
            }

            counts[environment] = count;
        }

        await transaction.SetCounterCursorAsync(environment, workerId, report.Epoch, report.Seq, ct);
        if (cursor == 0)
        {
            // Yeni epoch'ların seli depoyu büyütmesin. Meşguliyet kuralıyla çift grupta bir kez bulunur; yeni imleç en
            // yenisidir ve korunur.
            await transaction.DeleteOldCounterCursorsAsync(environment, workerId, MaxCursorsPerWorker, ct);
        }

        return new Outcome(Ack(report.Epoch, report.Seq, entries, values), Duplicate: false,
            report.Entries.Count - entries.Count, capacity);
    }

    // İşlemin kendi sayısı önce, sonra önbellek; ilk kullanımda depodan sayılır.
    private async Task<long> CountAsync(IConfigTransaction transaction, string environment,
        Dictionary<string, long> counts, CancellationToken ct) =>
        counts.TryGetValue(environment, out var count) || _counts.TryGetValue(environment, out count)
            ? count
            : await transaction.CountCountersAsync(environment, ct);

    private void Record(string environment, Outcome outcome)
    {
        if (outcome.WorkerUnknown)
        {
            _refused.Add(1, new KeyValuePair<string, object?>(ReasonTag, WorkerUnknownReason));
            return;
        }

        _batches.Add(1, new KeyValuePair<string, object?>(ResultTag,
            outcome.Duplicate ? DuplicateResult : AppliedResult));
        if (outcome.NotApplicable > 0)
        {
            _skipped.Add(outcome.NotApplicable, new KeyValuePair<string, object?>(ReasonTag, NotApplicableReason));
        }

        if (outcome.Capacity > 0)
        {
            _skipped.Add(outcome.Capacity, new KeyValuePair<string, object?>(ReasonTag, CapacityReason));
            if (_capacityLogged.TryAdd(environment, true))
            {
                LogCapacityReached(_logger, environment, _maxCounters);
            }
        }
    }

    // Mesaj ve anahtar yazılmaz: istisna mesajı depo ayrıntısı ya da gönderim içeriği taşıyabilir.
    private void RecordFailure(Exception exception)
    {
        _failures.Add(1);
        var now = _time.GetUtcNow();
        if (_lastFailureLog is { } last && now - last < FailureLogInterval)
        {
            _suppressedFailures++;
            return;
        }

        var suppressed = _suppressedFailures;
        _suppressedFailures = 0;
        _lastFailureLog = now;
        LogWriteFailed(_logger, exception.GetType().FullName, suppressed);
    }

    // İstek iş parçacıklarından çağrılır; an CAS ile tutulur. Ortam ve Worker yazılmaz: sınır tek bir Worker'a ait değildir.
    private void RecordQueueFull()
    {
        var now = _time.GetUtcNow().UtcTicks;
        var last = Interlocked.Read(ref _queueFullLoggedTicks);
        if (now - last < QueueFullLogInterval.Ticks
            || Interlocked.CompareExchange(ref _queueFullLoggedTicks, now, last) != last)
        {
            return;
        }

        LogQueueFull(_logger, _maxQueuedEntries);
    }

    // Girişlerle aynı sırada; bölümsüz giriş boş dize kalır ve özetlenmez.
    private string[] Pseudonymize(string environment, IReadOnlyList<CounterDelta> entries)
    {
        var partitions = new string[entries.Count];
        for (var i = 0; i < partitions.Length; i++)
        {
            var entry = entries[i];
            partitions[i] = _partitionKey.Pseudonymize(environment, entry.Scope, entry.Partition ?? "");
        }

        return partitions;
    }

    private StrongBox<long> Generation(string environment) =>
        _generations.GetOrAdd(environment, static _ => new StrongBox<long>());

    // Forget nesli girişi silmeden önce artırır: yazımla yarışan Forget ya buradaki ikinci okumada görülür ya da girişi
    // kendisi bu yazımdan sonra siler.
    private void UpdateCount(string environment, long count, long generation)
    {
        var current = Generation(environment);
        if (Volatile.Read(ref current.Value) == generation)
        {
            _counts[environment] = count;
            if (Volatile.Read(ref current.Value) == generation)
            {
                return;
            }
        }

        _counts.TryRemove(environment, out _);
    }

    private static CounterAck Ack(string epoch, long appliedSeq, List<CounterDelta> entries,
        IReadOnlyList<long?> values)
    {
        var totals = new List<CounterTotal>(entries.Count);
        for (var i = 0; i < entries.Count; i++)
        {
            if (values[i] is { } total)
            {
                var entry = entries[i];
                totals.Add(new CounterTotal
                {
                    Scope = entry.Scope,
                    Partition = entry.Partition,
                    Kind = entry.Kind,
                    WindowStart = entry.WindowStart,
                    WindowSeconds = entry.WindowSeconds,
                    Total = total,
                });
            }
        }

        return new CounterAck { Epoch = epoch, AppliedSeq = appliedSeq, Totals = totals };
    }

    [LoggerMessage(EventId = 1, EventName = "CounterCapacityReached", Level = LogLevel.Warning,
        Message = "Environment {Environment} reached its counter limit ({Limit} rows); new counter keys are counted "
            + "locally by the workers.")]
    private static partial void LogCapacityReached(ILogger logger, string environment, long limit);

    [LoggerMessage(EventId = 2, EventName = "CounterWriteFailed", Level = LogLevel.Warning,
        Message = "Counter write transaction failed ({ExceptionType}); the reports are not acknowledged and will be "
            + "resent. {Suppressed} similar failure(s) suppressed since the last entry.")]
    private static partial void LogWriteFailed(ILogger logger, string? exceptionType, long suppressed);

    [LoggerMessage(EventId = 3, EventName = "CounterQueueFull", Level = LogLevel.Warning,
        Message = "Counter queue is full ({Limit} entries); reports are refused and will be resent by the workers.")]
    private static partial void LogQueueFull(ILogger logger, long limit);

    // WorkerUnknown ise Ack null'dır: gönderim yazılmadı ve onaylanmaz.
    private readonly record struct Outcome(CounterAck? Ack, bool Duplicate, int NotApplicable, int Capacity,
        bool WorkerUnknown = false);

    /// <param name="partitions">Girişlerin depodaki bölümleri (özet ya da boş dize), girişlerle aynı sırada.</param>
    /// <param name="aborted">İsteğin iptali; işleme alınmadan iptal edilen gönderim yazılmaz.</param>
    /// <param name="completed">İlk tamamlanışta bir kez çağrılır (meşguliyet işaretini kaldırır).</param>
    private sealed class Pending(string environment, string workerId, CounterReport report, string[] partitions,
        CancellationToken aborted, Action<Pending> completed)
    {
        private readonly TaskCompletionSource<CounterAck?> _completion =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        private int _completed;

        public string Environment { get; } = environment;

        public string WorkerId { get; } = workerId;

        public CounterReport Report { get; } = report;

        public string[] Partitions { get; } = partitions;

        public CancellationToken Aborted { get; } = aborted;

        public Task<CounterAck?> Completion => _completion.Task;

        // İşaret sonuçtan önce kalkar: onayı alan Worker'ın hemen gelen sonraki isteği meşgul sayılmasın.
        public void Complete(CounterAck? ack)
        {
            if (Interlocked.Exchange(ref _completed, 1) != 0)
            {
                return;
            }

            completed(this);
            _completion.SetResult(ack);
        }
    }
}
