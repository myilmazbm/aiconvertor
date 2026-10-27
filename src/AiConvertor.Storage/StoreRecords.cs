using System.Globalization;
using System.Text;

namespace AiConvertor.Storage;

/// <summary>
/// Eklenecek ya da güncellenecek belge. Depo <paramref name="SchemaVersion"/>'ı yorumlamaz, olduğu gibi saklar.
/// <see cref="object.ToString"/> JSON içeriğini yazmaz, yalnız uzunluğunu (<c>JsonLength</c>) yazar.
/// </summary>
public sealed record DocumentWrite(string Kind, string Environment, string Id, int SchemaVersion, string Json)
{
    // 4G-8: JSON parola ve token hash'i taşıyabilir; kayıt bir loga ya da hata mesajına düşerse içerik sızmamalı.
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append(CultureInfo.InvariantCulture,
            $"Kind = {Kind}, Environment = {Environment}, Id = {Id}, SchemaVersion = {SchemaVersion}, JsonLength = {Json?.Length}");
        return true;
    }
}

/// <summary>
/// Saklanan belge. <paramref name="Version"/> her yazımda bir artar (ETag kaynağı). <see cref="object.ToString"/> JSON
/// içeriğini yazmaz, yalnız uzunluğunu (<c>JsonLength</c>) yazar.
/// </summary>
public sealed record StoredDocument(
    string Kind, string Environment, string Id, long Version, int SchemaVersion, string Json, DateTimeOffset UpdatedAt)
{
    // 4G-8: DocumentWrite ile aynı gerekçe.
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append(CultureInfo.InvariantCulture,
            $"Kind = {Kind}, Environment = {Environment}, Id = {Id}, Version = {Version}, SchemaVersion = {SchemaVersion}, ");
        builder.Append(CultureInfo.InvariantCulture, $"JsonLength = {Json?.Length}, UpdatedAt = {UpdatedAt:O}");
        return true;
    }
}

/// <summary>
/// Sayaç satırının anahtarı (K-024). <paramref name="WindowSeconds"/> pencere uzunluğudur; aynı anda başlayan dakika ve
/// saat pencereleri ayrı satırdır. Depo değerleri yorumlamaz; null bölümün boş dizeyle eşlenmesi çağıranın işidir.
/// </summary>
public sealed record StoredCounterKey(
    string Environment, string Scope, string Partition, string Kind, long WindowStart, long WindowSeconds);

/// <summary>Sayaca eklenecek delta. <paramref name="ExpiresAt"/> satırın silinebileceği Unix saniyesidir.</summary>
public sealed record CounterWrite(StoredCounterKey Key, long Delta, long ExpiresAt);

/// <summary>
/// Bir sayaç yazımının sonucu. <paramref name="Value"/> yazımdan sonraki değerdir; null ise giriş atlanmıştır (satır yok
/// ve ekleme hakkı kalmadı). <paramref name="Inserted"/> satırın bu yazımla eklendiğini bildirir.
/// </summary>
public sealed record CounterAddResult(long? Value, bool Inserted);

/// <summary>Eklenecek değişmez revizyon kaydı. <paramref name="Content"/> depo için opak baytlardır.</summary>
public sealed record RevisionWrite(
    string Environment,
    long Revision,
    string Actor,
    string Action,
    string? ProxyId,
    long? SourceRevision,
    string? Description,
    bool Keep,
    string Manifest,
    byte[] Content);

/// <summary>Manifest ve içerikle revizyon kaydı.</summary>
public sealed record RevisionRecord(
    string Environment,
    long Revision,
    DateTimeOffset CreatedAt,
    string Actor,
    string Action,
    string? ProxyId,
    long? SourceRevision,
    string? Description,
    bool Keep,
    string Manifest,
    byte[] Content);

/// <summary>İçerik ve manifest olmadan revizyon özeti (dağıtım geçmişi listeleri).</summary>
public sealed record RevisionSummaryRecord(
    string Environment,
    long Revision,
    DateTimeOffset CreatedAt,
    string Actor,
    string Action,
    string? ProxyId,
    long? SourceRevision,
    string? Description,
    bool Keep);

/// <summary>
/// Sınırlı revizyon budamasının sonucu (<see cref="IConfigTransaction.PruneRevisionsAsync"/>). <paramref name="Count"/>
/// silinen satır sayısıdır; <paramref name="MaxDeleted"/> silinen en büyük revizyondur, satır silinmediyse null.
/// <paramref name="More"/> silinmemiş aday kaldığını bildirir; çağıran sonraki işlemde yeniden budar.
/// </summary>
public sealed record RevisionPruneResult(int Count, long? MaxDeleted, bool More);

/// <summary>Eklenecek audit satırı; sıra numarası, zaman ve hash'i depo üretir.</summary>
public sealed record AuditEntry(string Actor, string Action, string Target, string Details);

/// <summary>Saklanan audit satırı. <paramref name="At"/> saklanan kanonik metindir; hash bu dize üzerinden hesaplanır.</summary>
public sealed record AuditRecord(
    long Sequence, string At, string Actor, string Action, string Target, string Details, string PreviousHash, string Hash);

/// <summary>
/// Audit sorgusu (<see cref="IConfigTransaction.QueryAuditAsync"/>). Null süzgeç uygulanmaz; verilen süzgeçler VE ile
/// birleşir. <paramref name="BeforeSequence"/> hariçtir (önceki sayfanın en küçük sıra numarası). <paramref name="Limit"/>
/// 1–1000'dir; depo denetler. <paramref name="Actor"/>, <paramref name="Action"/> ve <paramref name="Target"/> ordinal tam
/// eşitliktir. <paramref name="From"/> dahil, <paramref name="To"/> hariçtir.
/// </summary>
public sealed record AuditQuery(
    long? BeforeSequence,
    int Limit,
    string? Actor = null,
    string? Action = null,
    string? Target = null,
    DateTimeOffset? From = null,
    DateTimeOffset? To = null);

/// <summary>Sağlayıcıların ortak argüman denetimleri; her sağlayıcı aynı ihlalde aynı istisna türünü verir.</summary>
internal static class StoreGuard
{
    internal const int MaxLimit = 1000;

    /// <summary>Bir budama çağrısının silebileceği en çok revizyon satırı; tek yazıcı kilidi sınırlı süre tutulur.</summary>
    internal const int MaxRevisionPruneDelete = 10_000;

    internal static void RevisionKey(string environment, long revision)
    {
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentOutOfRangeException.ThrowIfLessThan(revision, 1);
    }

    internal static void RevisionPrune(string environment, int retain, int maxDelete)
    {
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentOutOfRangeException.ThrowIfLessThan(retain, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxDelete, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(maxDelete, MaxRevisionPruneDelete);
    }

    internal static void Key(string kind, string environment, string id)
    {
        ArgumentException.ThrowIfNullOrEmpty(kind);
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentException.ThrowIfNullOrEmpty(id);
    }

    internal static void Document(DocumentWrite write)
    {
        ArgumentNullException.ThrowIfNull(write);
        Key(write.Kind, write.Environment, write.Id);
        ArgumentNullException.ThrowIfNull(write.Json);
    }

    internal static void Revision(RevisionWrite write)
    {
        ArgumentNullException.ThrowIfNull(write);
        ArgumentNullException.ThrowIfNull(write.Environment);
        ArgumentOutOfRangeException.ThrowIfLessThan(write.Revision, 1);
        ArgumentNullException.ThrowIfNull(write.Actor);
        ArgumentNullException.ThrowIfNull(write.Action);
        ArgumentNullException.ThrowIfNull(write.Manifest);
        ArgumentNullException.ThrowIfNull(write.Content);
    }

    internal static void Audit(AuditEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ArgumentNullException.ThrowIfNull(entry.Actor);
        ArgumentNullException.ThrowIfNull(entry.Action);
        ArgumentNullException.ThrowIfNull(entry.Target);
        ArgumentNullException.ThrowIfNull(entry.Details);
    }

    internal static void Limit(int limit)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(limit, MaxLimit);
    }

    internal static void CounterKey(StoredCounterKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentException.ThrowIfNullOrEmpty(key.Environment);
        ArgumentException.ThrowIfNullOrEmpty(key.Scope);
        ArgumentNullException.ThrowIfNull(key.Partition);
        ArgumentException.ThrowIfNullOrEmpty(key.Kind);
        ArgumentOutOfRangeException.ThrowIfNegative(key.WindowStart);
        ArgumentOutOfRangeException.ThrowIfNegative(key.WindowSeconds);
    }

    internal static void CounterKeys(IReadOnlyList<StoredCounterKey> keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        for (var i = 0; i < keys.Count; i++)
        {
            CounterKey(keys[i]);
        }
    }

    // Bütün liste yazımdan önce denetlenir: geçersiz bir giriş, geçerli girişlerin de yazılmasını önler.
    internal static void CounterWrites(IReadOnlyList<CounterWrite> writes, int maxInserts)
    {
        ArgumentNullException.ThrowIfNull(writes);
        ArgumentOutOfRangeException.ThrowIfNegative(maxInserts);
        for (var i = 0; i < writes.Count; i++)
        {
            var write = writes[i];
            ArgumentNullException.ThrowIfNull(write, nameof(writes));
            CounterKey(write.Key);
            ArgumentOutOfRangeException.ThrowIfLessThan(write.Delta, 1);
            ArgumentOutOfRangeException.ThrowIfNegative(write.ExpiresAt);
        }
    }

    internal static void Cursor(string environment, string workerId, string epoch)
    {
        ArgumentException.ThrowIfNullOrEmpty(environment);
        ArgumentException.ThrowIfNullOrEmpty(workerId);
        ArgumentException.ThrowIfNullOrEmpty(epoch);
    }
}

/// <summary>
/// Deponun kanonik zaman metni: UTC, mikrosaniyeye kesilmiş, <c>yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'</c>. PostgreSQL
/// <c>timestamptz</c> hassasiyetiyle eşittir; audit <c>at</c> her sağlayıcıda bu metin olarak saklanır ve hash'e girer.
/// </summary>
internal static class StoreTime
{
    internal const string Format = "yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'";

    internal static string ToText(DateTimeOffset time)
    {
        var ticks = time.UtcTicks;
        return new DateTime(ticks - (ticks % 10), DateTimeKind.Utc).ToString(Format, CultureInfo.InvariantCulture);
    }

    internal static DateTimeOffset Parse(string text) =>
        DateTimeOffset.ParseExact(text, Format, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal);
}
