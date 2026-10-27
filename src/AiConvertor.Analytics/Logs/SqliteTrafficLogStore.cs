using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using AiConvertor.Core.Sync;
using AiConvertor.Storage.Sqlite;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace AiConvertor.Analytics.Logs;

/// <summary>
/// Ayrı SQLite FTS5 log deposu (K-036 (d); docs/gozlemlenebilirlik.md "Log deposu"). Veritabanı Storage'ın açılış
/// girişiyle (<see cref="SqliteDatabase"/>; <c>synchronous=NORMAL</c>, boyut tavanı) ilk çağrıda açılır ve göç uygulanır.
/// Açılış tek uçuşludur ve hatası önbelleğe alınmaz: sonraki çağrı yeniden dener. Yazımlar ve budama grupları süreç içi
/// bir semaforla sıralanır ve <c>BEGIN IMMEDIATE</c> ile tek işlemde yapılır. Aramalar en çok
/// <see cref="MaxConcurrentSearches"/> eşzamanlıdır; tavan doluysa arama beklemeden <see cref="LogStoreFailure.Busy"/>
/// alır. Her arama en çok <see cref="SearchTimeout"/> sürer; bütçe dolan arama <see cref="LogStoreFailure.Timeout"/> alır.
/// </summary>
/// <remarks>
/// Microsoft.Data.Sqlite'ın async yöntemleri iş parçacığında senkron çalışır; askıdaki depo en çok bir yazım ve dört arama
/// iş parçacığı tutar. Arama bütçesi ve çağıranın iptali çalışan deyimi de keser (Storage'ın
/// <see cref="SqliteInterrupt"/>'ı). <c>SQLITE_FULL</c> <see cref="LogStoreFailure.Full"/>, açılış, göç ve öteki SQLite
/// hataları <see cref="LogStoreFailure.Unavailable"/> olur. Değerler SQL'e yalnız parametreyle girer.
/// </remarks>
public sealed partial class SqliteTrafficLogStore : ITrafficLogStore, IAsyncDisposable
{
    /// <summary>Küresel arama tavanı.</summary>
    internal const int MaxConcurrentSearches = 4;

    /// <summary>Budamanın işlem başına sildiği en çok satır.</summary>
    internal const int PruneBatchSize = 10_000;

    /// <summary>
    /// Bir aramanın sunucu bütçesi. Bütçe arama tavandan yer aldığı anda başlar ve deponun <see cref="TimeProvider"/>'ıyla
    /// ölçülür; yapılandırılmaz.
    /// </summary>
    internal static readonly TimeSpan SearchTimeout = TimeSpan.FromSeconds(10);

    private const int SqliteFull = 13;
    private const int SqliteInterrupted = 9;

    private const string InsertSql =
        "INSERT INTO traffic_logs(at, environment, worker_id, revision, proxy_id, method, path, status, duration_ms, "
        + "client_ip, correlation_id, trace_id, error_code, consumer_id, credential_id, auth_method, proxy_key_client_id, "
        + "trace) VALUES ($at, $environment, $worker_id, $revision, $proxy_id, $method, $path, $status, $duration_ms, "
        + "$client_ip, $correlation_id, $trace_id, $error_code, $consumer_id, $credential_id, $auth_method, "
        + "$proxy_key_client_id, $trace);";

    private const string SelectSql =
        "SELECT id, environment, worker_id, at, revision, proxy_id, method, path, status, duration_ms, client_ip, "
        + "correlation_id, trace_id, error_code, consumer_id, credential_id, auth_method, proxy_key_client_id, trace "
        + "FROM traffic_logs WHERE environment = $environment";

    // Tam metin dalı: FTS5 dış döngüdür ve rowid'i azalan sırayla kendisi verir; LIMIT dolunca tarama durur. CROSS JOIN
    // birleşim sırasını sabitler. FTS tablosunun path, error_code, proxy_id ve consumer_id kolonları ad çakıştırır; bu
    // yüzden kolonlar t. ile nitelenir.
    private const string TextSelectSql =
        "SELECT t.id, t.environment, t.worker_id, t.at, t.revision, t.proxy_id, t.method, t.path, t.status, "
        + "t.duration_ms, t.client_ip, t.correlation_id, t.trace_id, t.error_code, t.consumer_id, t.credential_id, "
        + "t.auth_method, t.proxy_key_client_id, t.trace "
        + "FROM traffic_logs_fts CROSS JOIN traffic_logs t ON t.id = traffic_logs_fts.rowid "
        + "WHERE traffic_logs_fts MATCH $text";

    // Metinsiz aramanın imleci: before kaydının at'i. Ortam koşulu başka ortamın id'sini imleç yapmaz.
    private const string BeforeAtSql = "SELECT at FROM traffic_logs WHERE id = $before AND environment = $environment;";

    internal const string PruneSql =
        "DELETE FROM traffic_logs WHERE id IN (SELECT id FROM traffic_logs WHERE at < $cutoff ORDER BY at LIMIT $limit);";

    private readonly SqliteDatabase _database;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger _logger;

    // Dispose edilmezler: uçuştaki bir çağrı depo dispose edildikten sonra da semaforu bırakabilmelidir.
    private readonly SemaphoreSlim _openGate = new(1, 1);
    private readonly SemaphoreSlim _writeGate = new(1, 1);
    private int _searches;
    private bool _opened;
    private int _disposed;

    /// <summary>
    /// Seçeneklerdeki yol için depo oluşturur; dosyaya ilk çağrıda dokunulur. Arama bütçesi
    /// <see cref="TimeProvider.System"/> ile ölçülür.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> null.</exception>
    public SqliteTrafficLogStore(TrafficLogStoreOptions options)
        : this(options, TimeProvider.System)
    {
    }

    /// <summary>
    /// Seçeneklerdeki yol için depo oluşturur; dosyaya ilk çağrıda dokunulur. Arama bütçesi
    /// <paramref name="timeProvider"/> ile ölçülür. Log yazılmaz.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> ya da <paramref name="timeProvider"/> null.</exception>
    public SqliteTrafficLogStore(TrafficLogStoreOptions options, TimeProvider timeProvider)
        : this(options, timeProvider, NullLogger<SqliteTrafficLogStore>.Instance)
    {
    }

    /// <summary>
    /// Seçeneklerdeki yol için depo oluşturur; dosyaya ilk çağrıda dokunulur. Arama bütçesi
    /// <paramref name="timeProvider"/> ile ölçülür; açılışın şema uyuşmazlığı <paramref name="logger"/>'a yazılır.
    /// </summary>
    /// <exception cref="ArgumentNullException">Bir argüman null.</exception>
    public SqliteTrafficLogStore(TrafficLogStoreOptions options, TimeProvider timeProvider,
        ILogger<SqliteTrafficLogStore> logger)
        : this(Required(options).DatabasePath, new SqliteDatabaseOptions
        {
            Synchronous = SqliteSynchronous.Normal,
            MaxDatabaseBytes = options.MaxDatabaseBytes,
        }, Required(timeProvider), Required(logger))
    {
    }

    /// <summary>
    /// Test seam'i: giriş seçenekleri doğrudan verilir (ör. 64 MiB'tan küçük tavan). <paramref name="timeProvider"/> null
    /// ise <see cref="TimeProvider.System"/>, <paramref name="logger"/> null ise log yazılmaz.
    /// </summary>
    internal SqliteTrafficLogStore(string databasePath, SqliteDatabaseOptions databaseOptions,
        TimeProvider? timeProvider = null, ILogger? logger = null)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
        _logger = logger ?? NullLogger.Instance;
        _database = new SqliteDatabase(databasePath, databaseOptions);
    }

    /// <summary>
    /// Test seam'i: arama tavandan bir yer aldıktan ve bütçesi başladıktan hemen sonra, depo açılmadan önce çağrılır.
    /// Kanca aramanın bağlı belirtecini (çağıranın belirteci ve bütçe) alır. Üretimde null'dır.
    /// </summary>
    internal Func<CancellationToken, Task>? SearchStarted { get; init; }

    /// <summary>
    /// Test seam'i (mimari §5): kesme işleyicisi (<see cref="SqliteInterrupt.InterruptOn"/>) aramanın bağlantısına
    /// kurulduktan sonra, aramanın deyimi çalışmadan hemen önce çağrılır (metinsiz aramanın <c>before</c> okuması kancadan
    /// öncedir). Kanca aramanın komutunu ve bağlı belirtecini alır. Üretimde null'dır.
    /// </summary>
    internal Func<SqliteCommand, CancellationToken, Task>? SearchInterruptInstalled { get; init; }

    /// <summary>Test seam'i: arama bütçesini ölçen saat.</summary>
    internal TimeProvider SearchClock => _timeProvider;

    /// <inheritdoc />
    public async Task WriteAsync(string environment, string workerId, IReadOnlyList<TrafficLogMessage> records,
        CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrEmpty(environment);
        ArgumentException.ThrowIfNullOrEmpty(workerId);
        ArgumentNullException.ThrowIfNull(records);
        foreach (var record in records)
        {
            ArgumentNullException.ThrowIfNull(record, nameof(records));
        }

        ThrowIfDisposed();
        if (records.Count == 0)
        {
            return;
        }

        await EnsureOpenAsync(ct).ConfigureAwait(false);
        await _writeGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await using var connection = await _database.OpenAsync(ct).ConfigureAwait(false);
            await using var transaction = connection.BeginTransaction(deferred: false);
            await using var command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = InsertSql;
            var parameters = InsertParameters(command, environment, workerId);
            foreach (var record in records)
            {
                Bind(parameters, record);
                await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            await transaction.CommitAsync(ct).ConfigureAwait(false);
        }
        catch (SqliteException ex)
        {
            throw Failure(ex, ct);
        }
        finally
        {
            _writeGate.Release();
        }
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<StoredTrafficLog>> SearchAsync(TrafficLogQuery query, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(query);
        query.Validate();
        ThrowIfDisposed();
        if (query.Text is { } text && !TrafficLogQuery.HasToken(text))
        {
            return [];
        }

        if (Interlocked.Increment(ref _searches) > MaxConcurrentSearches)
        {
            Interlocked.Decrement(ref _searches);
            throw new LogStoreUnavailableException(LogStoreFailure.Busy);
        }

        // Bütçe yuvayla başlar: kanca, açılış, bağlantı ve okuma aynı süreyi paylaşır. Hata eşlemesinde çağıranın belirteci
        // önce denetlenir: istemci iptali OperationCanceledException, bütçe Timeout'tur (7M2-3; tavanın dolması Busy).
        // Bütçe çalışan deyimi SQLITE_INTERRUPT ile, adımlar arasında ve açılışta OperationCanceledException ile keser.
        CancellationTokenSource? budget = null;
        CancellationTokenSource? linked = null;
        try
        {
            budget = new CancellationTokenSource(SearchTimeout, _timeProvider);
            linked = CancellationTokenSource.CreateLinkedTokenSource(ct, budget.Token);
            return await SearchCoreAsync(query, linked.Token).ConfigureAwait(false);
        }
        catch (SqliteException ex) when (!ct.IsCancellationRequested
            && ((ex.SqliteErrorCode & 0xFF) == SqliteInterrupted || budget is { IsCancellationRequested: true }))
        {
            throw new LogStoreUnavailableException(LogStoreFailure.Timeout, ex);
        }
        catch (SqliteException ex)
        {
            throw Failure(ex, ct);
        }
        catch (OperationCanceledException ex) when (!ct.IsCancellationRequested
            && budget is { IsCancellationRequested: true })
        {
            throw new LogStoreUnavailableException(LogStoreFailure.Timeout, ex);
        }
        catch (JsonException ex)
        {
            // İz bu depo tarafından yazılır; okunamıyorsa dosya bozulmuştur.
            throw new LogStoreUnavailableException(LogStoreFailure.Unavailable, ex);
        }
        finally
        {
            linked?.Dispose();
            budget?.Dispose();
            Interlocked.Decrement(ref _searches);
        }
    }

    /// <inheritdoc />
    /// <remarks>
    /// Her işlem en çok <see cref="PruneBatchSize"/> satırı <c>(at)</c> indeksiyle seçip siler; daha az satır silinene
    /// dek yinelenir. Yazımlar gruplar arasında araya girebilir.
    /// </remarks>
    public async Task<int> PruneAsync(DateTimeOffset cutoff, CancellationToken ct)
    {
        ThrowIfDisposed();
        await EnsureOpenAsync(ct).ConfigureAwait(false);
        var cutoffMilliseconds = CeilingUnixMilliseconds(cutoff);
        var total = 0;
        while (true)
        {
            int deleted;
            await _writeGate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                await using var connection = await _database.OpenAsync(ct).ConfigureAwait(false);
                await using var transaction = connection.BeginTransaction(deferred: false);
                await using var command = connection.CreateCommand();
                command.Transaction = transaction;
                command.CommandText = PruneSql;
                command.Parameters.AddWithValue("$cutoff", cutoffMilliseconds);
                command.Parameters.AddWithValue("$limit", PruneBatchSize);
                deleted = await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                await transaction.CommitAsync(ct).ConfigureAwait(false);
            }
            catch (SqliteException ex)
            {
                throw Failure(ex, ct);
            }
            finally
            {
                _writeGate.Release();
            }

            total += deleted;
            if (deleted < PruneBatchSize)
            {
                return total;
            }
        }
    }

    /// <summary>
    /// Bağlantı havuzunu açılış kapısının içinde boşaltır (<see cref="SqliteDatabase.DisposeAsync"/>). Sonraki çağrılar
    /// <see cref="ObjectDisposedException"/> verir. İkinci çağrı etkisizdir.
    /// </summary>
    public ValueTask DisposeAsync() =>
        Interlocked.Exchange(ref _disposed, 1) == 0 ? _database.DisposeAsync() : ValueTask.CompletedTask;

    /// <summary>
    /// Unix milisaniyesine yukarı yuvarlar. <c>at</c> tam milisaniyedir: <c>at ≥ t</c> ⇔ <c>at ≥ ⌈t⌉</c> ve
    /// <c>at &lt; t</c> ⇔ <c>at &lt; ⌈t⌉</c>.
    /// </summary>
    internal static long CeilingUnixMilliseconds(DateTimeOffset value) =>
        value.ToUnixTimeMilliseconds() + (value.UtcTicks % TimeSpan.TicksPerMillisecond == 0 ? 0 : 1);

    private static T Required<T>(T value, [CallerArgumentExpression(nameof(value))] string? name = null)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(value, name);
        return value;
    }

    private async Task EnsureOpenAsync(CancellationToken ct)
    {
        if (Volatile.Read(ref _opened))
        {
            return;
        }

        await _openGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_opened)
            {
                return;
            }

            ThrowIfDisposed();
            await _database.InitializeAsync(ct).ConfigureAwait(false);
            bool usable;
            await using (var connection = await _database.OpenAsync(ct).ConfigureAwait(false))
            {
                usable = await TrafficLogSchema.ApplyAsync(connection, ct).ConfigureAwait(false);
            }

            if (!usable)
            {
                // 7G3-1: açılış denemesi başına bir kez; ileti sabittir, yol ve içerik taşımaz.
                LogSchemaMismatch(_logger);
                throw new LogStoreUnavailableException(LogStoreFailure.Unavailable);
            }

            Volatile.Write(ref _opened, true);
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException)
        {
            ct.ThrowIfCancellationRequested();
            throw new LogStoreUnavailableException(LogStoreFailure.Unavailable, ex);
        }
        finally
        {
            _openGate.Release();
        }
    }

    // Belirteç bağlıdır (çağıran ve bütçe); kancaya, açılışa, bağlantıya, deyim kesmeye ve okumaya verilir.
    private async Task<IReadOnlyList<StoredTrafficLog>> SearchCoreAsync(TrafficLogQuery query, CancellationToken token)
    {
        if (SearchStarted is { } started)
        {
            await started(token).ConfigureAwait(false);
        }

        await EnsureOpenAsync(token).ConfigureAwait(false);
        await using var connection = await _database.OpenAsync(token).ConfigureAwait(false);

        // Metinsiz aramanın imleci (at, id)'dir: before kaydının at'i aramayla aynı okuma işleminde okunur. İşlem
        // işleyiciden önce açılır; böylece geri alması işleyici kaldırıldıktan sonradır ve kesilmez.
        await using var transaction = query.Text is null && query.BeforeId is not null
            ? connection.BeginTransaction(deferred: true)
            : null;

        // Bildirim sırası: işleyici okuyucudan sonra, bağlantı havuza dönmeden önce kaldırılır.
        using var interrupt = SqliteInterrupt.InterruptOn(connection, token);
        long? beforeAt = null;
        if (transaction is not null)
        {
            await using var lookup = BeforeAtCommand(connection, query);
            lookup.Transaction = transaction;

            // Kayıt bu ortamda yoksa arama koşmaz.
            if (await lookup.ExecuteScalarAsync(token).ConfigureAwait(false) is not long at)
            {
                return [];
            }

            beforeAt = at;
        }

        await using var command = SearchCommand(connection, query, beforeAt);
        command.Transaction = transaction;
        if (SearchInterruptInstalled is { } installed)
        {
            await installed(command, token).ConfigureAwait(false);
        }

        await using var reader = await command.ExecuteReaderAsync(token).ConfigureAwait(false);
        var results = new List<StoredTrafficLog>();
        while (await reader.ReadAsync(token).ConfigureAwait(false))
        {
            results.Add(Read(reader));
        }

        return results;
    }

    // İptal edilen komut SQLite hatasıyla da bitebilir; iptal istendiyse çağıran iptali görür.
    private static Exception Failure(SqliteException ex, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        return new LogStoreUnavailableException(
            (ex.SqliteErrorCode & 0xFF) == SqliteFull ? LogStoreFailure.Full : LogStoreFailure.Unavailable, ex);
    }

    private static SqliteParameter[] InsertParameters(SqliteCommand command, string environment, string workerId)
    {
        command.Parameters.AddWithValue("$environment", environment);
        command.Parameters.AddWithValue("$worker_id", workerId);
        return
        [
            command.Parameters.Add("$at", SqliteType.Integer),
            command.Parameters.Add("$revision", SqliteType.Integer),
            command.Parameters.Add("$proxy_id", SqliteType.Text),
            command.Parameters.Add("$method", SqliteType.Text),
            command.Parameters.Add("$path", SqliteType.Text),
            command.Parameters.Add("$status", SqliteType.Integer),
            command.Parameters.Add("$duration_ms", SqliteType.Real),
            command.Parameters.Add("$client_ip", SqliteType.Text),
            command.Parameters.Add("$correlation_id", SqliteType.Text),
            command.Parameters.Add("$trace_id", SqliteType.Text),
            command.Parameters.Add("$error_code", SqliteType.Text),
            command.Parameters.Add("$consumer_id", SqliteType.Text),
            command.Parameters.Add("$credential_id", SqliteType.Text),
            command.Parameters.Add("$auth_method", SqliteType.Text),
            command.Parameters.Add("$proxy_key_client_id", SqliteType.Text),
            command.Parameters.Add("$trace", SqliteType.Text),
        ];
    }

    // Sıra InsertParameters'takiyle aynıdır. Kodla kurulan kayıtta zorunlu alan null olabilir; NOT NULL kuralı onu
    // SQLite hatasıyla reddeder. İz JSON metni olarak saklanır; depo onu yorumlamaz.
    private static void Bind(SqliteParameter[] parameters, TrafficLogMessage record)
    {
        parameters[0].Value = record.At;
        parameters[1].Value = record.Revision;
        parameters[2].Value = Nullable(record.ProxyId);
        parameters[3].Value = Nullable(record.Method);
        parameters[4].Value = Nullable(record.Path);
        parameters[5].Value = record.Status;
        parameters[6].Value = record.DurationMs;
        parameters[7].Value = Nullable(record.ClientIp);
        parameters[8].Value = Nullable(record.CorrelationId);
        parameters[9].Value = Nullable(record.TraceId);
        parameters[10].Value = Nullable(record.ErrorCode);
        parameters[11].Value = Nullable(record.ConsumerId);
        parameters[12].Value = Nullable(record.CredentialId);
        parameters[13].Value = Nullable(record.AuthMethod);
        parameters[14].Value = Nullable(record.ProxyKeyClientId);
        parameters[15].Value = record.Trace is { } trace
            ? JsonSerializer.Serialize(trace, SyncJsonContext.Default.TraceMessage)
            : DBNull.Value;
    }

    private static object Nullable(string? value) => value is null ? DBNull.Value : value;

    /// <summary>
    /// Metinsiz aramanın imleç okuması: <see cref="TrafficLogQuery.BeforeId"/> kaydının bu ortamdaki <c>at</c>'i (Unix ms);
    /// kayıt yoksa sonuç null'dır. Arama <see cref="SearchCommand"/>'a bu değeri verir.
    /// </summary>
    /// <exception cref="ArgumentException">Sorguda <see cref="TrafficLogQuery.BeforeId"/> yok.</exception>
    internal static SqliteCommand BeforeAtCommand(SqliteConnection connection, TrafficLogQuery query)
    {
        if (query.BeforeId is not { } before)
        {
            throw new ArgumentException("The query has no BeforeId.", nameof(query));
        }

        var command = connection.CreateCommand();
        command.CommandText = BeforeAtSql;
        command.Parameters.AddWithValue("$before", before);
        command.Parameters.AddWithValue("$environment", query.Environment);
        return command;
    }

    /// <summary>
    /// Aramanın komutu; testler sorgu planını bununla okur.
    /// <list type="bullet">
    /// <item>Metinsiz dal <c>(at, id)</c> azalan sıralanır. Sekiz süzgecin her biri (environment, kolon, at) indeksiyle,
    /// süzgeçsiz arama (environment, at) indeksiyle taranır; tarama pencerenin üst ucundan başlar ve <c>Limit</c> dolunca
    /// biter. <see cref="TrafficLogQuery.BeforeId"/> verildiyse <paramref name="beforeAt"/> o kaydın <c>at</c>'idir
    /// (<see cref="BeforeAtCommand"/>) ve sonuç <c>(at, id)</c> sırasında o kaydın ardındaki kayıtlardır. Zaman koşulları
    /// planlayıcıya <c>likely()</c> ile verilir; böylece süzgeçli aramada indeksi süzgecin eşitliği seçer.</item>
    /// <item>Tam metin dalında FTS5 dış döngüdür: eşleşmeleri en yeniden (<c>rowid</c> azalan) başlayarak verir, satır
    /// birincil anahtarla okunur ve tarama <c>Limit</c> dolunca durur. <c>BeforeId</c> <c>rowid &lt; before</c>'dur.</item>
    /// </list>
    /// </summary>
    /// <exception cref="ArgumentException">
    /// <paramref name="beforeAt"/> yalnız metinsiz ve <c>BeforeId</c>'li sorguda verilir ve orada zorunludur.
    /// </exception>
    internal static SqliteCommand SearchCommand(SqliteConnection connection, TrafficLogQuery query, long? beforeAt = null)
    {
        var text = query.Text;
        if ((text is null && query.BeforeId is not null) != beforeAt.HasValue)
        {
            throw new ArgumentException("beforeAt is required exactly for a BeforeId search without Text.",
                nameof(beforeAt));
        }

        var command = connection.CreateCommand();
        var table = text is null ? "" : "t.";
        StringBuilder sql;
        if (text is null)
        {
            sql = new StringBuilder(SelectSql);
        }
        else
        {
            sql = new StringBuilder(TextSelectSql);
            command.Parameters.AddWithValue("$text", TrafficLogQuery.ToPhrase(text));
            if (query.BeforeId is { } textBefore)
            {
                sql.Append(" AND traffic_logs_fts.rowid < $before");
                command.Parameters.AddWithValue("$before", textBefore);
            }

            sql.Append(" AND t.environment = $environment");
        }

        // Metinsiz dalda zaman koşulları likely() içindedir (T-M9c-08 Karar 6). İstatistiksiz SQLite planlayıcısı (3.50 ve
        // 3.53) iki uçlu aralıkta her indeksin satır kestirimini aynı tabana indirir ve satırı dar olan (environment, at)
        // indeksini seçer. likely() aralığın seçiciliğini kestirimden çıkarır; seçimi süzgecin eşitliği yapar. Koşullar
        // yine indeksin iki ucudur. Seçim planlayıcının kestirimine bağlıdır; SQLite yükselirse plan testleri sapmayı
        // yakalar. Tam metin dalına ipucu konmaz.
        var (hint, hintEnd) = text is null ? ("likely(", ")") : ("", "");
        command.Parameters.AddWithValue("$environment", query.Environment);
        if (query.From is { } from)
        {
            sql.Append(" AND ").Append(hint).Append(table).Append("at >= $from").Append(hintEnd);
            command.Parameters.AddWithValue("$from", CeilingUnixMilliseconds(from));
        }

        // İmleç ile pencerenin üst ucundan yalnız sıkı olanı yazılır; öteki onun sonucudur. Planlayıcı indeks aralığının üst
        // ucunu böylece tek koşuldan alır ve sonraki sayfa önceki sayfaların satırlarını yeniden taramaz.
        var to = query.To is { } upper ? CeilingUnixMilliseconds(upper) : (long?)null;
        var cursor = beforeAt is { } at && (to is null || at < to.Value);
        if (to is { } toValue && !cursor)
        {
            sql.Append(" AND ").Append(hint).Append(table).Append("at < $to").Append(hintEnd);
            command.Parameters.AddWithValue("$to", toValue);
        }

        Equal(command, sql, table, "proxy_id", query.ProxyId);
        Equal(command, sql, table, "status", query.Status);
        Equal(command, sql, table, "method", query.Method);
        Equal(command, sql, table, "consumer_id", query.ConsumerId);
        Equal(command, sql, table, "correlation_id", query.CorrelationId);
        Equal(command, sql, table, "trace_id", query.TraceId);
        Equal(command, sql, table, "client_ip", query.ClientIp);
        Equal(command, sql, table, "error_code", query.ErrorCode);
        if (text is null)
        {
            // (at, id) < (before_at, before). at ≥ to olan imleçte pencerenin bütün satırları imlecin ardındadır.
            if (cursor)
            {
                sql.Append(" AND likely(at <= $before_at) AND (at < $before_at OR id < $before)");
                command.Parameters.AddWithValue("$before_at", beforeAt!.Value);
                command.Parameters.AddWithValue("$before", query.BeforeId!.Value);
            }

            sql.Append(" ORDER BY at DESC, id DESC LIMIT $limit;");
        }
        else
        {
            sql.Append(" ORDER BY traffic_logs_fts.rowid DESC LIMIT $limit;");
        }

        command.Parameters.AddWithValue("$limit", query.Limit);
        command.CommandText = sql.ToString();
        return command;
    }

    // Kolon adı sabittir; değer yalnız parametreyle girer. TEXT eşitliği BINARY harmanlamayla ordinal tam eşitliktir.
    private static void Equal(SqliteCommand command, StringBuilder sql, string table, string column, object? value)
    {
        if (value is null)
        {
            return;
        }

        sql.Append(" AND ").Append(table).Append(column).Append(" = $").Append(column);
        command.Parameters.AddWithValue("$" + column, value);
    }

    private static StoredTrafficLog Read(SqliteDataReader reader) => new(
        reader.GetInt64(0),
        reader.GetString(1),
        reader.GetString(2),
        new TrafficLogMessage
        {
            At = reader.GetInt64(3),
            Revision = reader.GetInt64(4),
            ProxyId = NullableString(reader, 5),
            Method = reader.GetString(6),
            Path = reader.GetString(7),
            Status = reader.GetInt32(8),
            DurationMs = reader.GetDouble(9),
            ClientIp = NullableString(reader, 10),
            CorrelationId = reader.GetString(11),
            TraceId = reader.GetString(12),
            ErrorCode = NullableString(reader, 13),
            ConsumerId = NullableString(reader, 14),
            CredentialId = NullableString(reader, 15),
            AuthMethod = NullableString(reader, 16),
            ProxyKeyClientId = NullableString(reader, 17),

            // Gevşek okuma: geri alınan bir binary daha yeni sürümün yazdığı izi bilinmeyen alanlarıyla da okur.
            Trace = reader.IsDBNull(18)
                ? null
                : JsonSerializer.Deserialize(reader.GetString(18), SyncJsonContext.Client.TraceMessage),
        });

    private static string? NullableString(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : reader.GetString(ordinal);

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

    [LoggerMessage(EventId = 1, EventName = "LogStoreSchemaMismatch", Level = LogLevel.Error,
        Message = "The log database has schema version 1 without AUTOINCREMENT ids (it was created by an early "
            + "development build); the log store stays unavailable until the database file is deleted.")]
    private static partial void LogSchemaMismatch(ILogger logger);
}
