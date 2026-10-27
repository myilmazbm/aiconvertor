using Microsoft.Data.Sqlite;

namespace AiConvertor.Storage.Sqlite;

/// <summary>
/// SQLite şema göçleri (docs/depolama.md "Göçler"). Göçler sıralıdır; her biri kendi <c>BEGIN IMMEDIATE</c> işleminde
/// uygulanır ve <c>schema_migrations</c>'a kaydedilir. Yayımlanmış bir göç değiştirilmez; değişiklik yeni göçtür.
/// </summary>
internal static class SqliteMigrations
{
    private const string CreateMigrationsTable =
        "CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);";

    // İndis + 1 = göç sürümü.
    private static readonly string[] Scripts =
    [
        """
        CREATE TABLE documents(kind TEXT NOT NULL, environment TEXT NOT NULL, id TEXT NOT NULL, version INTEGER NOT NULL,
            schema_version INTEGER NOT NULL, json TEXT NOT NULL, updated_at TEXT NOT NULL,
            PRIMARY KEY(kind, environment, id)) WITHOUT ROWID;
        CREATE TABLE doc_keys(kind TEXT NOT NULL, environment TEXT NOT NULL, key TEXT NOT NULL, doc_id TEXT NOT NULL,
            PRIMARY KEY(kind, environment, key)) WITHOUT ROWID;
        CREATE TABLE environment_revision(environment TEXT PRIMARY KEY, rev INTEGER NOT NULL);
        CREATE TABLE revisions(environment TEXT NOT NULL, rev INTEGER NOT NULL, created_at TEXT NOT NULL,
            actor TEXT NOT NULL, action TEXT NOT NULL, proxy_id TEXT, source_rev INTEGER, description TEXT,
            keep INTEGER NOT NULL, manifest TEXT NOT NULL, content BLOB NOT NULL, PRIMARY KEY(environment, rev));
        CREATE TABLE audit(seq INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
            target TEXT NOT NULL, details TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
        CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
        CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
        CREATE TABLE counters(environment TEXT NOT NULL, scope TEXT NOT NULL, partition TEXT NOT NULL,
            window_start INTEGER NOT NULL, value INTEGER NOT NULL, updated_at TEXT NOT NULL,
            PRIMARY KEY(environment, scope, partition, window_start));
        """,

        // Göç 1'deki counters tablosunun okuma ve yazma API'si hiç olmadı; tabloyu yeniden kurmak veri kaybettirmez.
        """
        DROP TABLE counters;
        CREATE TABLE counters(environment TEXT NOT NULL, scope TEXT NOT NULL, partition TEXT NOT NULL, kind TEXT NOT NULL,
            window_seconds INTEGER NOT NULL, window_start INTEGER NOT NULL, value INTEGER NOT NULL,
            expires_at INTEGER NOT NULL, updated_at TEXT NOT NULL,
            PRIMARY KEY(environment, scope, partition, kind, window_seconds, window_start)) WITHOUT ROWID;
        CREATE INDEX counters_by_expiry ON counters(expires_at);
        CREATE TABLE counter_cursors(environment TEXT NOT NULL, worker_id TEXT NOT NULL, epoch TEXT NOT NULL,
            seq INTEGER NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY(environment, worker_id, epoch)) WITHOUT ROWID;
        CREATE INDEX counter_cursors_by_update ON counter_cursors(updated_at);
        """,

        // K-027: bölüm bundan sonra kontrol düzleminde takma adlandırılır; düz metin satırlar ve onların imleçleri birlikte
        // silinir. Göç aynı zamanda sürüm çitidir: eski binary bu depoyu açamaz ve düz metin yazamaz.
        "DELETE FROM counters; DELETE FROM counter_cursors;",
    ];

    /// <summary>Bu binary'nin bildiği en büyük göç sürümü.</summary>
    internal static int LatestVersion => Scripts.Length;

    /// <summary>
    /// Bekleyen göçleri sırayla uygular. Sürüm her göçün kendi IMMEDIATE işleminde yeniden okunur; böylece aynı dosyada
    /// eşzamanlı başlatılan ikinci örnek, birincinin uyguladığı göçü tekrar denemez.
    /// </summary>
    internal static async Task ApplyAsync(SqliteConnection connection, TimeProvider time, CancellationToken ct)
    {
        while (true)
        {
            await using var transaction = connection.BeginTransaction(deferred: false);
            await ExecuteAsync(connection, transaction, CreateMigrationsTable, ct).ConfigureAwait(false);

            long current;
            await using (var query = Command(connection, transaction, "SELECT COALESCE(MAX(version), 0) FROM schema_migrations;"))
            {
                current = (long)(await query.ExecuteScalarAsync(ct).ConfigureAwait(false))!;
            }

            if (current > LatestVersion)
            {
                throw new StoreSchemaException(current, LatestVersion);
            }

            if (current == LatestVersion)
            {
                await transaction.CommitAsync(ct).ConfigureAwait(false);
                return;
            }

            var next = current + 1;
            await ExecuteAsync(connection, transaction, Scripts[next - 1], ct).ConfigureAwait(false);
            await using (var record = Command(
                connection, transaction, "INSERT INTO schema_migrations(version, applied_at) VALUES ($version, $at);"))
            {
                record.Parameters.AddWithValue("$version", next);
                record.Parameters.AddWithValue("$at", StoreTime.ToText(time.GetUtcNow()));
                await record.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            await transaction.CommitAsync(ct).ConfigureAwait(false);
        }
    }

    private static SqliteCommand Command(SqliteConnection connection, SqliteTransaction transaction, string sql)
    {
        var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        return command;
    }

    private static async Task ExecuteAsync(SqliteConnection connection, SqliteTransaction transaction, string sql, CancellationToken ct)
    {
        await using var command = Command(connection, transaction, sql);
        await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }
}
