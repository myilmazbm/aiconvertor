using Microsoft.Data.Sqlite;

namespace AiConvertor.Storage.Sqlite;

/// <summary>
/// SQLite işlemi. Yazma işlemi deponun yazma semaforunu tutar ve <c>BEGIN IMMEDIATE</c> ile açılır; okuma işlemi
/// ertelenmiş <c>BEGIN</c> ile açılır ve WAL anlık görüntüsünü görür. Semafor commit ya da dispose'da bir kez bırakılır.
/// </summary>
internal sealed class SqliteConfigTransaction : IConfigTransaction
{
    private const string DocumentColumns = "kind, environment, id, version, schema_version, json, updated_at";

    private const string CounterKeyFilter =
        "environment = $env AND scope = $scope AND partition = $partition AND kind = $kind " +
        "AND window_seconds = $seconds AND window_start = $start";

    // Metinler sabittir: toplu çağrıdaki her giriş aynı hazır ifadeyi kullanır, giriş başına SQL derlenmez.
    // Toplam long sınırında doyar (5b2G-5): taşan INTEGER toplamını SQLite REAL'e çevirirdi ve okuma fırlatırdı. Sınır
    // karşılaştırmasının kendisi taşmaz: koşul yalnız deltanın işaretine uygun dalda anlamlıdır. -9223372036854775808
    // sabit olarak yazılmaz; ayrıştırıcı 9223372036854775808'i önce REAL okur.
    internal const string UpdateCounterSql =
        "UPDATE counters SET value = CASE " +
        "WHEN $delta > 0 AND value > 9223372036854775807 - $delta THEN 9223372036854775807 " +
        "WHEN $delta < 0 AND value < (-9223372036854775807 - 1) - $delta THEN (-9223372036854775807 - 1) " +
        "ELSE value + $delta END, " +
        "expires_at = max(expires_at, $expires), updated_at = $at WHERE " + CounterKeyFilter + " RETURNING value;";

    private const string InsertCounterSql =
        "INSERT INTO counters(environment, scope, partition, kind, window_seconds, window_start, value, expires_at, " +
        "updated_at) VALUES ($env, $scope, $partition, $kind, $seconds, $start, $delta, $expires, $at);";

    private const string SelectCounterSql = "SELECT value FROM counters WHERE " + CounterKeyFilter + ";";

    // Tablo WITHOUT ROWID'dir: satırlar birincil anahtarın satır değeriyle seçilir. Alt sorgu counters_by_expiry
    // indeksini kullanır; tek bir çağrı tek yazıcı kilidini sınırlı süre tutar (5b2M-2).
    internal const string DeleteExpiredCountersSql =
        "DELETE FROM counters WHERE (environment, scope, partition, kind, window_seconds, window_start) IN (" +
        "SELECT environment, scope, partition, kind, window_seconds, window_start FROM counters " +
        "WHERE expires_at <= $now LIMIT $limit);";

    // Metin sabittir; süzgeç değerleri yalnız parametreyle girer. seq rowid'dir: üst sınır her zaman verilir ki tarama
    // sayfa sınırından başlasın. Metin sütunlarının BINARY sıralaması ordinal eşitliktir; kanonik zaman metninin sözlük
    // sırası zaman sırasıdır.
    internal const string QueryAuditSql =
        "SELECT seq, at, actor, action, target, details, prev_hash, hash FROM audit WHERE seq < $before " +
        "AND ($actor IS NULL OR actor = $actor) AND ($action IS NULL OR action = $action) " +
        "AND ($target IS NULL OR target = $target) AND ($from IS NULL OR at >= $from) " +
        "AND ($to IS NULL OR at < $to) ORDER BY seq DESC LIMIT $limit;";

    // Budama adayları: en yeni $retain satırın, keep işaretlilerin ve korunan revizyonun dışındakiler. Alt sorgular
    // (environment, rev) birincil anahtar indeksini kullanır. Aday kalıp kalmadığı aynı süzgeçle ayrıca sorulur.
    private const string PruneCandidates =
        "FROM revisions WHERE environment = $env AND keep = 0 AND rev <> $protected AND rev NOT IN (" +
        "SELECT rev FROM revisions WHERE environment = $env ORDER BY rev DESC LIMIT $retain)";

    private const string PruneRevisionsSql =
        "DELETE FROM revisions WHERE environment = $env AND rev IN (SELECT rev " + PruneCandidates +
        " ORDER BY rev LIMIT $max) RETURNING rev;";

    private const string PruneMoreSql = "SELECT EXISTS (SELECT 1 " + PruneCandidates + ");";

    private const int SqliteInterrupted = 9;

    private readonly SqliteConnection _connection;
    private readonly SqliteTransaction _transaction;
    private readonly TimeProvider _time;
    private readonly SemaphoreSlim? _writeGate;
    private readonly Func<SqliteCommand, CancellationToken, Task>? _auditInterruptInstalled;
    private bool _completed;

    internal SqliteConfigTransaction(SqliteConnection connection, SqliteTransaction transaction, TimeProvider time,
        SemaphoreSlim? writeGate, Func<SqliteCommand, CancellationToken, Task>? auditInterruptInstalled = null)
    {
        _connection = connection;
        _transaction = transaction;
        _time = time;
        _writeGate = writeGate;
        _auditInterruptInstalled = auditInterruptInstalled;
    }

    public async Task<StoredDocument?> GetDocumentAsync(string kind, string environment, string id, CancellationToken ct)
    {
        EnsureActive(write: false);
        StoreGuard.Key(kind, environment, id);
        await using var command = CreateCommand(
            $"SELECT {DocumentColumns} FROM documents WHERE kind = $kind AND environment = $env AND id = $id;");
        AddKey(command, kind, environment, id);
        await using var reader = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false) ? ReadDocument(reader) : null;
    }

    public async Task<IReadOnlyList<StoredDocument>> ListDocumentsAsync(string kind, string? environment, CancellationToken ct)
    {
        EnsureActive(write: false);
        ArgumentException.ThrowIfNullOrEmpty(kind);
        await using var command = CreateCommand(environment is null
            ? $"SELECT {DocumentColumns} FROM documents WHERE kind = $kind ORDER BY environment, id;"
            : $"SELECT {DocumentColumns} FROM documents WHERE kind = $kind AND environment = $env ORDER BY environment, id;");
        command.Parameters.AddWithValue("$kind", kind);
        if (environment is not null)
        {
            command.Parameters.AddWithValue("$env", environment);
        }

        var documents = new List<StoredDocument>();
        await using var reader = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            documents.Add(ReadDocument(reader));
        }

        return documents;
    }

    public async Task<bool> TryInsertDocumentAsync(DocumentWrite write, CancellationToken ct)
    {
        EnsureActive(write: true);
        StoreGuard.Document(write);
        await using var command = CreateCommand(
            $"INSERT INTO documents({DocumentColumns}) VALUES ($kind, $env, $id, 1, $sv, $json, $at) " +
            "ON CONFLICT(kind, environment, id) DO NOTHING;");
        AddDocument(command, write);
        return await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 1;
    }

    public async Task<long?> TryUpdateDocumentAsync(DocumentWrite write, long expectedVersion, CancellationToken ct)
    {
        EnsureActive(write: true);
        StoreGuard.Document(write);
        await using var command = CreateCommand(
            "UPDATE documents SET version = version + 1, schema_version = $sv, json = $json, updated_at = $at " +
            "WHERE kind = $kind AND environment = $env AND id = $id AND version = $expected RETURNING version;");
        AddDocument(command, write);
        command.Parameters.AddWithValue("$expected", expectedVersion);
        return (long?)await command.ExecuteScalarAsync(ct).ConfigureAwait(false);
    }

    public async Task<bool> TryDeleteDocumentAsync(
        string kind, string environment, string id, long? expectedVersion, CancellationToken ct)
    {
        EnsureActive(write: true);
        StoreGuard.Key(kind, environment, id);
        await using var command = CreateCommand(
            "DELETE FROM documents WHERE kind = $kind AND environment = $env AND id = $id " +
            "AND ($expected IS NULL OR version = $expected);");
        AddKey(command, kind, environment, id);
        command.Parameters.AddWithValue("$expected", (object?)expectedVersion ?? DBNull.Value);
        return await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 1;
    }

    public async Task<long> GetRevisionAsync(string environment, CancellationToken ct)
    {
        EnsureActive(write: false);
        ArgumentNullException.ThrowIfNull(environment);
        await using var command = CreateCommand("SELECT rev FROM environment_revision WHERE environment = $env;");
        command.Parameters.AddWithValue("$env", environment);
        return (long?)await command.ExecuteScalarAsync(ct).ConfigureAwait(false) ?? 0;
    }

    public async Task<long?> TryAdvanceRevisionAsync(string environment, long expectedRevision, CancellationToken ct)
    {
        EnsureActive(write: true);
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentOutOfRangeException.ThrowIfNegative(expectedRevision);
        if (expectedRevision == 0)
        {
            await using var insert = CreateCommand(
                "INSERT INTO environment_revision(environment, rev) VALUES ($env, 1) ON CONFLICT(environment) DO NOTHING;");
            insert.Parameters.AddWithValue("$env", environment);
            return await insert.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 1 ? 1 : null;
        }

        await using var command = CreateCommand(
            "UPDATE environment_revision SET rev = rev + 1 WHERE environment = $env AND rev = $expected RETURNING rev;");
        command.Parameters.AddWithValue("$env", environment);
        command.Parameters.AddWithValue("$expected", expectedRevision);
        return (long?)await command.ExecuteScalarAsync(ct).ConfigureAwait(false);
    }

    public async Task<bool> TryInsertRevisionAsync(RevisionWrite write, CancellationToken ct)
    {
        EnsureActive(write: true);
        StoreGuard.Revision(write);
        await using var command = CreateCommand(
            "INSERT INTO revisions(environment, rev, created_at, actor, action, proxy_id, source_rev, description, keep, " +
            "manifest, content) VALUES ($env, $rev, $at, $actor, $action, $proxy, $source, $description, $keep, " +
            "$manifest, $content) ON CONFLICT(environment, rev) DO NOTHING;");
        var p = command.Parameters;
        p.AddWithValue("$env", write.Environment);
        p.AddWithValue("$rev", write.Revision);
        p.AddWithValue("$at", Now());
        p.AddWithValue("$actor", write.Actor);
        p.AddWithValue("$action", write.Action);
        p.AddWithValue("$proxy", (object?)write.ProxyId ?? DBNull.Value);
        p.AddWithValue("$source", (object?)write.SourceRevision ?? DBNull.Value);
        p.AddWithValue("$description", (object?)write.Description ?? DBNull.Value);
        p.AddWithValue("$keep", write.Keep ? 1 : 0);
        p.AddWithValue("$manifest", write.Manifest);
        p.Add("$content", SqliteType.Blob).Value = write.Content;
        return await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 1;
    }

    public async Task<RevisionRecord?> GetRevisionRecordAsync(string environment, long revision, CancellationToken ct)
    {
        EnsureActive(write: false);
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentOutOfRangeException.ThrowIfLessThan(revision, 1);
        await using var command = CreateCommand(
            "SELECT rev, created_at, actor, action, proxy_id, source_rev, description, keep, manifest, content " +
            "FROM revisions WHERE environment = $env AND rev = $rev;");
        command.Parameters.AddWithValue("$env", environment);
        command.Parameters.AddWithValue("$rev", revision);
        await using var reader = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            return null;
        }

        var s = ReadSummary(reader, environment);
        return new RevisionRecord(s.Environment, s.Revision, s.CreatedAt, s.Actor, s.Action, s.ProxyId,
            s.SourceRevision, s.Description, s.Keep, reader.GetString(8), reader.GetFieldValue<byte[]>(9));
    }

    public async Task<IReadOnlyList<RevisionSummaryRecord>> ListRevisionSummariesAsync(
        string environment, long minRevision, long? beforeRevision, int limit, CancellationToken ct)
    {
        EnsureActive(write: false);
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentOutOfRangeException.ThrowIfLessThan(minRevision, 1);
        if (beforeRevision is { } before)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(before, 1, nameof(beforeRevision));
        }

        StoreGuard.Limit(limit);
        await using var command = CreateCommand(
            "SELECT rev, created_at, actor, action, proxy_id, source_rev, description, keep FROM revisions " +
            "WHERE environment = $env AND rev >= $min AND ($before IS NULL OR rev < $before) ORDER BY rev DESC LIMIT $limit;");
        command.Parameters.AddWithValue("$env", environment);
        command.Parameters.AddWithValue("$min", minRevision);
        command.Parameters.AddWithValue("$before", (object?)beforeRevision ?? DBNull.Value);
        command.Parameters.AddWithValue("$limit", limit);
        var summaries = new List<RevisionSummaryRecord>();
        await using var reader = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            summaries.Add(ReadSummary(reader, environment));
        }

        return summaries;
    }

    public async Task<bool> DeleteRevisionAsync(string environment, long revision, CancellationToken ct)
    {
        EnsureActive(write: true);
        StoreGuard.RevisionKey(environment, revision);
        await using var command = CreateCommand("DELETE FROM revisions WHERE environment = $env AND rev = $rev;");
        command.Parameters.AddWithValue("$env", environment);
        command.Parameters.AddWithValue("$rev", revision);
        return await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 1;
    }

    public async Task<bool> SetRevisionKeepAsync(string environment, long revision, bool keep, CancellationToken ct)
    {
        EnsureActive(write: true);
        StoreGuard.RevisionKey(environment, revision);
        // SQLite değeri aynı olan satırı da değişen sayar: satır varsa sonuç 1'dir.
        await using var command = CreateCommand(
            "UPDATE revisions SET keep = $keep WHERE environment = $env AND rev = $rev;");
        command.Parameters.AddWithValue("$env", environment);
        command.Parameters.AddWithValue("$rev", revision);
        command.Parameters.AddWithValue("$keep", keep ? 1 : 0);
        return await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 1;
    }

    public async Task<RevisionPruneResult> PruneRevisionsAsync(
        string environment, int retain, long protectedRevision, int maxDelete, CancellationToken ct)
    {
        EnsureActive(write: true);
        StoreGuard.RevisionPrune(environment, retain, maxDelete);
        var count = 0;
        long? maxDeleted = null;
        await using (var delete = CreateCommand(PruneRevisionsSql))
        {
            AddPruneParameters(delete, environment, retain, protectedRevision);
            delete.Parameters.AddWithValue("$max", maxDelete);
            await using var reader = await delete.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                // RETURNING sırası tanımsızdır; en büyük değer ayrıca tutulur.
                var rev = reader.GetInt64(0);
                count++;
                maxDeleted = Math.Max(maxDeleted ?? rev, rev);
            }
        }

        await using var more = CreateCommand(PruneMoreSql);
        AddPruneParameters(more, environment, retain, protectedRevision);
        var remaining = (long)(await more.ExecuteScalarAsync(ct).ConfigureAwait(false))!;
        return new RevisionPruneResult(count, maxDeleted, remaining != 0);
    }

    public async Task<long> AppendAuditAsync(AuditEntry entry, CancellationToken ct)
    {
        EnsureActive(write: true);
        StoreGuard.Audit(entry);
        long sequence = 1;
        var previousHash = AuditHash.Genesis;
        await using (var last = CreateCommand("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1;"))
        await using (var reader = await last.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            if (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                sequence = reader.GetInt64(0) + 1;
                previousHash = reader.GetString(1);
            }
        }

        var at = Now();
        var hash = AuditHash.Compute(sequence, at, entry.Actor, entry.Action, entry.Target, entry.Details, previousHash);
        await using var command = CreateCommand(
            "INSERT INTO audit(seq, at, actor, action, target, details, prev_hash, hash) " +
            "VALUES ($seq, $at, $actor, $action, $target, $details, $prev, $hash);");
        var p = command.Parameters;
        p.AddWithValue("$seq", sequence);
        p.AddWithValue("$at", at);
        p.AddWithValue("$actor", entry.Actor);
        p.AddWithValue("$action", entry.Action);
        p.AddWithValue("$target", entry.Target);
        p.AddWithValue("$details", entry.Details);
        p.AddWithValue("$prev", previousHash);
        p.AddWithValue("$hash", hash);
        await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        return sequence;
    }

    public async Task<IReadOnlyList<AuditRecord>> ListAuditAsync(long afterSequence, int limit, CancellationToken ct)
    {
        EnsureActive(write: false);
        StoreGuard.Limit(limit);
        await using var command = CreateCommand(
            "SELECT seq, at, actor, action, target, details, prev_hash, hash FROM audit WHERE seq > $after " +
            "ORDER BY seq LIMIT $limit;");
        command.Parameters.AddWithValue("$after", afterSequence);
        command.Parameters.AddWithValue("$limit", limit);
        var records = new List<AuditRecord>();
        await using var reader = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            records.Add(ReadAudit(reader));
        }

        return records;
    }

    public async Task<IReadOnlyList<AuditRecord>> QueryAuditAsync(AuditQuery query, CancellationToken ct)
    {
        EnsureActive(write: false);
        ArgumentNullException.ThrowIfNull(query);
        StoreGuard.Limit(query.Limit);

        // Bütçe (7M2-4) deponun saatiyle ölçülür ve çağıranın belirteciyle bağlanır. Hata eşlemesinde önce çağıranın
        // belirteci denetlenir: çağıranın iptali OperationCanceledException, bütçe StoreQueryTimeoutException'dır.
        using var budget = new CancellationTokenSource(SqliteConfigStore.AuditQueryTimeout, _time);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, budget.Token);
        var token = linked.Token;
        try
        {
            await using var command = CreateCommand(QueryAuditSql);
            var p = command.Parameters;
            p.AddWithValue("$before", query.BeforeSequence ?? long.MaxValue);
            p.AddWithValue("$actor", (object?)query.Actor ?? DBNull.Value);
            p.AddWithValue("$action", (object?)query.Action ?? DBNull.Value);
            p.AddWithValue("$target", (object?)query.Target ?? DBNull.Value);
            p.AddWithValue("$from", query.From is { } from ? StoreTime.ToText(from) : DBNull.Value);
            p.AddWithValue("$to", query.To is { } to ? StoreTime.ToText(to) : DBNull.Value);
            p.AddWithValue("$limit", query.Limit);

            // İşleyici okuyucudan sonra, bu çağrı biterken kaldırılır: işlemin sonraki deyimleri (audit sorgusu, yazım,
            // commit) ve bağlantının havuzdaki sonraki kullanıcısı kesilmez.
            using var interrupt = SqliteInterrupt.InterruptOn(_connection, token);
            if (_auditInterruptInstalled is { } installed)
            {
                await installed(command, token).ConfigureAwait(false);
            }

            var records = new List<AuditRecord>();
            await using var reader = await command.ExecuteReaderAsync(token).ConfigureAwait(false);
            while (await reader.ReadAsync(token).ConfigureAwait(false))
            {
                records.Add(ReadAudit(reader));
            }

            return records;
        }
        catch (SqliteException ex) when ((ex.SqliteErrorCode & 0xFF) == SqliteInterrupted && token.IsCancellationRequested)
        {
            ct.ThrowIfCancellationRequested();
            throw new StoreQueryTimeoutException(ex);
        }
        catch (OperationCanceledException ex) when (!ct.IsCancellationRequested && budget.IsCancellationRequested)
        {
            throw new StoreQueryTimeoutException(ex);
        }
    }

    public async Task<IReadOnlyList<CounterAddResult>> AddCountersAsync(
        IReadOnlyList<CounterWrite> writes, int maxInserts, CancellationToken ct)
    {
        EnsureActive(write: true);
        StoreGuard.CounterWrites(writes, maxInserts);
        if (writes.Count == 0)
        {
            return [];
        }

        var now = Now();
        await using var update = CreateCommand(UpdateCounterSql);
        await using var insert = CreateCommand(InsertCounterSql);
        var updateParameters = new CounterParameters(update, now);
        var insertParameters = new CounterParameters(insert, now);
        var results = new CounterAddResult[writes.Count];
        var inserted = 0;
        for (var i = 0; i < writes.Count; i++)
        {
            var write = writes[i];
            updateParameters.Set(write);
            if ((long?)await update.ExecuteScalarAsync(ct).ConfigureAwait(false) is { } value)
            {
                results[i] = new CounterAddResult(value, Inserted: false);
            }
            else if (inserted < maxInserts)
            {
                insertParameters.Set(write);
                await insert.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
                inserted++;
                results[i] = new CounterAddResult(write.Delta, Inserted: true);
            }
            else
            {
                results[i] = new CounterAddResult(null, Inserted: false);
            }
        }

        return results;
    }

    public async Task<IReadOnlyList<long?>> GetCountersAsync(IReadOnlyList<StoredCounterKey> keys, CancellationToken ct)
    {
        EnsureActive(write: false);
        StoreGuard.CounterKeys(keys);
        if (keys.Count == 0)
        {
            return [];
        }

        await using var command = CreateCommand(SelectCounterSql);
        var parameters = new CounterParameters(command, now: null);
        var values = new long?[keys.Count];
        for (var i = 0; i < keys.Count; i++)
        {
            parameters.Set(keys[i]);
            values[i] = (long?)await command.ExecuteScalarAsync(ct).ConfigureAwait(false);
        }

        return values;
    }

    public async Task<long> CountCountersAsync(string environment, CancellationToken ct)
    {
        EnsureActive(write: false);
        ArgumentException.ThrowIfNullOrEmpty(environment);
        await using var command = CreateCommand("SELECT count(*) FROM counters WHERE environment = $env;");
        command.Parameters.AddWithValue("$env", environment);
        return (long)(await command.ExecuteScalarAsync(ct).ConfigureAwait(false))!;
    }

    public async Task<int> DeleteExpiredCountersAsync(long nowUnixSeconds, int limit, CancellationToken ct)
    {
        EnsureActive(write: true);
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        await using var command = CreateCommand(DeleteExpiredCountersSql);
        command.Parameters.AddWithValue("$now", nowUnixSeconds);
        command.Parameters.AddWithValue("$limit", limit);
        return await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<int> DeleteEnvironmentCountersAsync(string environment, CancellationToken ct)
    {
        EnsureActive(write: true);
        ArgumentException.ThrowIfNullOrEmpty(environment);
        await using (var cursors = CreateCommand("DELETE FROM counter_cursors WHERE environment = $env;"))
        {
            cursors.Parameters.AddWithValue("$env", environment);
            await cursors.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await using var counters = CreateCommand("DELETE FROM counters WHERE environment = $env;");
        counters.Parameters.AddWithValue("$env", environment);
        return await counters.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<long> GetCounterCursorAsync(string environment, string workerId, string epoch, CancellationToken ct)
    {
        EnsureActive(write: false);
        StoreGuard.Cursor(environment, workerId, epoch);
        await using var command = CreateCommand(
            "SELECT seq FROM counter_cursors WHERE environment = $env AND worker_id = $worker AND epoch = $epoch;");
        AddCursor(command, environment, workerId, epoch);
        return (long?)await command.ExecuteScalarAsync(ct).ConfigureAwait(false) ?? 0;
    }

    public async Task SetCounterCursorAsync(string environment, string workerId, string epoch, long seq, CancellationToken ct)
    {
        EnsureActive(write: true);
        StoreGuard.Cursor(environment, workerId, epoch);
        ArgumentOutOfRangeException.ThrowIfLessThan(seq, 1);
        await using var command = CreateCommand(
            "INSERT INTO counter_cursors(environment, worker_id, epoch, seq, updated_at) " +
            "VALUES ($env, $worker, $epoch, $seq, $at) ON CONFLICT(environment, worker_id, epoch) " +
            "DO UPDATE SET seq = excluded.seq, updated_at = excluded.updated_at;");
        AddCursor(command, environment, workerId, epoch);
        command.Parameters.AddWithValue("$seq", seq);
        command.Parameters.AddWithValue("$at", Now());
        await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<int> DeleteStaleCounterCursorsAsync(DateTimeOffset updatedBefore, CancellationToken ct)
    {
        EnsureActive(write: true);
        // Kanonik zaman metni sabit genişliktedir; metin sırası zaman sırasıyla aynıdır.
        await using var command = CreateCommand("DELETE FROM counter_cursors WHERE updated_at < $before;");
        command.Parameters.AddWithValue("$before", StoreTime.ToText(updatedBefore));
        return await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task<int> DeleteOldCounterCursorsAsync(string environment, string workerId, int keep, CancellationToken ct)
    {
        EnsureActive(write: true);
        ArgumentException.ThrowIfNullOrEmpty(environment);
        ArgumentException.ThrowIfNullOrEmpty(workerId);
        ArgumentOutOfRangeException.ThrowIfLessThan(keep, 1);
        // Kanonik zaman metninin sırası zaman sırasıdır. Eşitliği epoch'un varsayılan BINARY (ordinal) sırası bozar; aynı
        // işlemde yazılan imleçlerde de tutulan küme belirlenimli olur. Birincil anahtarın (environment, worker_id) öneki
        // iki taramayı da çiftle sınırlar; ek indeks gerekmez.
        await using var command = CreateCommand(
            "DELETE FROM counter_cursors WHERE environment = $env AND worker_id = $worker AND epoch NOT IN (" +
            "SELECT epoch FROM counter_cursors WHERE environment = $env AND worker_id = $worker " +
            "ORDER BY updated_at DESC, epoch DESC LIMIT $keep);");
        command.Parameters.AddWithValue("$env", environment);
        command.Parameters.AddWithValue("$worker", workerId);
        command.Parameters.AddWithValue("$keep", keep);
        return await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task CommitAsync(CancellationToken ct)
    {
        EnsureActive(write: false);
        try
        {
            await _transaction.CommitAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            await CompleteAsync().ConfigureAwait(false);
        }
    }

    public ValueTask DisposeAsync() => _completed ? ValueTask.CompletedTask : CompleteAsync();

    /// <summary>
    /// İşlemin bağlantısında komut oluşturur. SQLite'a özel testler PRAGMA ve ham SQL denetimini bununla yapar.
    /// </summary>
    internal SqliteCommand CreateCommand(string sql)
    {
        var command = _connection.CreateCommand();
        command.Transaction = _transaction;
        command.CommandText = sql;
        return command;
    }

    private void EnsureActive(bool write)
    {
        if (_completed)
        {
            throw new InvalidOperationException("The configuration store transaction has already been completed.");
        }

        if (write && _writeGate is null)
        {
            throw new InvalidOperationException("Write operations are not allowed in a read transaction.");
        }
    }

    // Commit edilmemiş işlem burada geri alınır. Semafor, geri alma ya da bağlantı kapatma başarısız olsa da bırakılır.
    private async ValueTask CompleteAsync()
    {
        _completed = true;
        try
        {
            try
            {
                await _transaction.DisposeAsync().ConfigureAwait(false);
            }
            finally
            {
                await _connection.DisposeAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            _writeGate?.Release();
        }
    }

    private string Now() => StoreTime.ToText(_time.GetUtcNow());

    private static void AddKey(SqliteCommand command, string kind, string environment, string id)
    {
        command.Parameters.AddWithValue("$kind", kind);
        command.Parameters.AddWithValue("$env", environment);
        command.Parameters.AddWithValue("$id", id);
    }

    private void AddDocument(SqliteCommand command, DocumentWrite write)
    {
        AddKey(command, write.Kind, write.Environment, write.Id);
        command.Parameters.AddWithValue("$sv", write.SchemaVersion);
        command.Parameters.AddWithValue("$json", write.Json);
        command.Parameters.AddWithValue("$at", Now());
    }

    private static void AddPruneParameters(SqliteCommand command, string environment, int retain, long protectedRevision)
    {
        command.Parameters.AddWithValue("$env", environment);
        command.Parameters.AddWithValue("$retain", retain);
        command.Parameters.AddWithValue("$protected", protectedRevision);
    }

    private static void AddCursor(SqliteCommand command, string environment, string workerId, string epoch)
    {
        command.Parameters.AddWithValue("$env", environment);
        command.Parameters.AddWithValue("$worker", workerId);
        command.Parameters.AddWithValue("$epoch", epoch);
    }

    private static StoredDocument ReadDocument(SqliteDataReader reader) => new(
        reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetInt64(3), reader.GetInt32(4),
        reader.GetString(5), StoreTime.Parse(reader.GetString(6)));

    private static AuditRecord ReadAudit(SqliteDataReader reader) => new(
        reader.GetInt64(0), reader.GetString(1), reader.GetString(2), reader.GetString(3), reader.GetString(4),
        reader.GetString(5), reader.GetString(6), reader.GetString(7));

    private static RevisionSummaryRecord ReadSummary(SqliteDataReader reader, string environment) => new(
        environment,
        reader.GetInt64(0),
        StoreTime.Parse(reader.GetString(1)),
        reader.GetString(2),
        reader.GetString(3),
        reader.IsDBNull(4) ? null : reader.GetString(4),
        reader.IsDBNull(5) ? null : reader.GetInt64(5),
        reader.IsDBNull(6) ? null : reader.GetString(6),
        reader.GetInt64(7) != 0);

    /// <summary>
    /// Sayaç komutunun parametreleri. Bir kez eklenir; toplu çağrıda her girişte yalnız değerleri değişir, böylece komut
    /// yeniden derlenmeden kullanılır. <c>now</c> verilirse yazma parametreleri (<c>$delta</c>, <c>$expires</c>,
    /// <c>$at</c>) de eklenir.
    /// </summary>
    private sealed class CounterParameters
    {
        private readonly SqliteParameter _environment;
        private readonly SqliteParameter _scope;
        private readonly SqliteParameter _partition;
        private readonly SqliteParameter _kind;
        private readonly SqliteParameter _seconds;
        private readonly SqliteParameter _start;
        private readonly SqliteParameter? _delta;
        private readonly SqliteParameter? _expires;

        internal CounterParameters(SqliteCommand command, string? now)
        {
            var p = command.Parameters;
            _environment = p.Add("$env", SqliteType.Text);
            _scope = p.Add("$scope", SqliteType.Text);
            _partition = p.Add("$partition", SqliteType.Text);
            _kind = p.Add("$kind", SqliteType.Text);
            _seconds = p.Add("$seconds", SqliteType.Integer);
            _start = p.Add("$start", SqliteType.Integer);
            if (now is not null)
            {
                _delta = p.Add("$delta", SqliteType.Integer);
                _expires = p.Add("$expires", SqliteType.Integer);
                p.AddWithValue("$at", now);
            }
        }

        internal void Set(StoredCounterKey key)
        {
            _environment.Value = key.Environment;
            _scope.Value = key.Scope;
            _partition.Value = key.Partition;
            _kind.Value = key.Kind;
            _seconds.Value = key.WindowSeconds;
            _start.Value = key.WindowStart;
        }

        internal void Set(CounterWrite write)
        {
            Set(write.Key);
            _delta!.Value = write.Delta;
            _expires!.Value = write.ExpiresAt;
        }
    }
}
