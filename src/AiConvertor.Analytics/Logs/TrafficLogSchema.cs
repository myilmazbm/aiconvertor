using System.Globalization;
using Microsoft.Data.Sqlite;

namespace AiConvertor.Analytics.Logs;

/// <summary>
/// Log deposunun şeması ve küçük göç yürütücüsü (docs/gozlemlenebilirlik.md "Log deposu"; 4M-6: Storage'ın yürütücüsü
/// yeniden kullanılmaz). Göçler sıralıdır; her biri kendi <c>BEGIN IMMEDIATE</c> işleminde uygulanır ve
/// <c>log_schema_migrations</c>'a yazılır. Yayımlanmış bir göç değiştirilmez; değişiklik yeni göçtür. Göç 1 tabloyu, FTS
/// dizinini ve ilk indeksleri kurar; göç 2 sekiz süzgecin zaman sıralı indekslerini kurar (K-036 (d) 2026-10-22 eki).
/// </summary>
internal static class TrafficLogSchema
{
    private const string CreateMigrationsTable =
        "CREATE TABLE IF NOT EXISTS log_schema_migrations(version INTEGER NOT NULL);";

    // İndis + 1 = göç sürümü. FTS tablosu dış içeriklidir: metin traffic_logs'ta bir kez tutulur, dizini tetikleyiciler
    // güncel tutar. Satırlar değişmez; güncelleme tetikleyicisi yoktur. `id` AUTOINCREMENT'tir: budanan ya da silinen
    // kaydın id'si yeniden verilmez (T-M7-DZ-04).
    private static readonly string[] Scripts =
    [
        """
        CREATE TABLE traffic_logs(id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, environment TEXT NOT NULL,
            worker_id TEXT NOT NULL, revision INTEGER NOT NULL, proxy_id TEXT, method TEXT NOT NULL, path TEXT NOT NULL,
            status INTEGER NOT NULL CHECK(status BETWEEN 100 AND 599), duration_ms REAL NOT NULL, client_ip TEXT,
            correlation_id TEXT NOT NULL, trace_id TEXT NOT NULL, error_code TEXT, consumer_id TEXT, credential_id TEXT,
            auth_method TEXT, proxy_key_client_id TEXT, trace TEXT);
        CREATE INDEX traffic_logs_by_environment ON traffic_logs(environment, id);
        CREATE INDEX traffic_logs_by_environment_at ON traffic_logs(environment, at);
        CREATE INDEX traffic_logs_by_correlation_id ON traffic_logs(environment, correlation_id);
        CREATE INDEX traffic_logs_by_trace_id ON traffic_logs(environment, trace_id);
        CREATE INDEX traffic_logs_by_at ON traffic_logs(at);
        CREATE VIRTUAL TABLE traffic_logs_fts USING fts5(path, error_code, proxy_id, consumer_id,
            content='traffic_logs', content_rowid='id', tokenize='unicode61 remove_diacritics 0');
        CREATE TRIGGER traffic_logs_fts_insert AFTER INSERT ON traffic_logs BEGIN
            INSERT INTO traffic_logs_fts(rowid, path, error_code, proxy_id, consumer_id)
            VALUES (new.id, new.path, new.error_code, new.proxy_id, new.consumer_id);
        END;
        CREATE TRIGGER traffic_logs_fts_delete AFTER DELETE ON traffic_logs BEGIN
            INSERT INTO traffic_logs_fts(traffic_logs_fts, rowid, path, error_code, proxy_id, consumer_id)
            VALUES ('delete', old.id, old.path, old.error_code, old.proxy_id, old.consumer_id);
        END;
        """,

        // Göç 2: metinsiz arama (at, id) azalan sıralanır. (environment, kolon, at) indeksi eşitliği, zaman aralığını ve
        // sırayı birlikte karşılar: tarama pencerenin üst ucunda başlar ve Limit dolunca biter. rowid her indeksin örtük son
        // kolonudur ve eşit at'te id sırasını verir. Göç 1'in (environment, kolon) biçimli iki indeksi pencereli sorguda
        // seçilmez; bu yüzden aynı adla yeniden kurulur.
        """
        CREATE INDEX traffic_logs_by_proxy_id ON traffic_logs(environment, proxy_id, at);
        CREATE INDEX traffic_logs_by_status ON traffic_logs(environment, status, at);
        CREATE INDEX traffic_logs_by_method ON traffic_logs(environment, method, at);
        CREATE INDEX traffic_logs_by_consumer_id ON traffic_logs(environment, consumer_id, at);
        CREATE INDEX traffic_logs_by_client_ip ON traffic_logs(environment, client_ip, at);
        CREATE INDEX traffic_logs_by_error_code ON traffic_logs(environment, error_code, at);
        DROP INDEX traffic_logs_by_correlation_id;
        CREATE INDEX traffic_logs_by_correlation_id ON traffic_logs(environment, correlation_id, at);
        DROP INDEX traffic_logs_by_trace_id;
        CREATE INDEX traffic_logs_by_trace_id ON traffic_logs(environment, trace_id, at);
        """,
    ];

    // sqlite_sequence yalnız AUTOINCREMENT'li bir tablo kurulunca oluşur ve silinemez.
    private const string HasSequenceTableSql =
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_sequence';";

    /// <summary>Bu binary'nin bildiği en büyük göç sürümü.</summary>
    internal static int LatestVersion => Scripts.Length;

    /// <summary>Test seam'i: <paramref name="version"/> göçünün betiği (1 … <see cref="LatestVersion"/>).</summary>
    internal static string Script(int version) => Scripts[version - 1];

    /// <summary>
    /// Bekleyen göçleri sırayla uygular. Sürüm her göçün IMMEDIATE işleminde yeniden okunur; aynı dosyayı açan ikinci
    /// süreç birincinin uyguladığı göçü yinelemez. Daha yeni sürümlü veritabanı geri alınan işlemle reddedilir ve dosya
    /// değişmez.
    /// </summary>
    /// <returns>
    /// Şema kullanılabilirse true. Sürümü 1 olan ama <c>sqlite_sequence</c> tablosu olmayan veritabanında false döner
    /// (7G3-1) ve işlem geri alınır; dosya değişmez.
    /// </returns>
    /// <exception cref="LogStoreUnavailableException">Veritabanının sürümü bu binary'ninkinden yeni.</exception>
    internal static async Task<bool> ApplyAsync(SqliteConnection connection, CancellationToken ct)
    {
        while (true)
        {
            await using var transaction = connection.BeginTransaction(deferred: false);
            await ExecuteAsync(connection, transaction, CreateMigrationsTable, ct).ConfigureAwait(false);

            long current;
            await using (var query = Command(connection, transaction,
                "SELECT COALESCE(MAX(version), 0) FROM log_schema_migrations;"))
            {
                current = (long)(await query.ExecuteScalarAsync(ct).ConfigureAwait(false))!;
            }

            if (current > LatestVersion)
            {
                throw new LogStoreUnavailableException(LogStoreFailure.Unavailable, new NotSupportedException(string.Create(
                    CultureInfo.InvariantCulture,
                    $"The log database schema version {current} is newer than this binary supports ({LatestVersion}).")));
            }

            // 7G3-1: göç 1 T-M7-DZ-04'te yerinde değişti; daha önce kurulan geliştirme veritabanında traffic_logs.id
            // AUTOINCREMENT'siz kaldı ve silinen id yeniden verilebilir. Göç 1 artık değişmez (K-036 (d)); böyle bir
            // dosya fail-closed reddedilir.
            if (current == 1)
            {
                await using var sequence = Command(connection, transaction, HasSequenceTableSql);
                if ((long)(await sequence.ExecuteScalarAsync(ct).ConfigureAwait(false))! == 0)
                {
                    return false;
                }
            }

            if (current == LatestVersion)
            {
                await transaction.CommitAsync(ct).ConfigureAwait(false);
                return true;
            }

            var next = current + 1;
            await ExecuteAsync(connection, transaction, Scripts[next - 1], ct).ConfigureAwait(false);
            await using (var record = Command(connection, transaction,
                "INSERT INTO log_schema_migrations(version) VALUES ($version);"))
            {
                record.Parameters.AddWithValue("$version", next);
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

    private static async Task ExecuteAsync(SqliteConnection connection, SqliteTransaction transaction, string sql,
        CancellationToken ct)
    {
        await using var command = Command(connection, transaction, sql);
        await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }
}
