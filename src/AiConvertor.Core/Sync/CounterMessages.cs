namespace AiConvertor.Core.Sync;

// Sayaç alışverişinin dört mesajı (docs/senkron-protokolu.md "Mesajlar" ve "Sayaç birleştirme", K-024). JSON snake_case'tir,
// null alanlar yazılmaz. Kayıtlar liste taşıdığı için kayıt eşitliği listeleri başvuruyla karşılaştırır; içerik eşitliği
// JSON üzerinden denetlenir.

/// <summary>
/// <c>POST counters</c> gövdesinin bir girişi: bir sayaç yuvasında Worker'ın onaylanmamış artışı. Birleştirme anahtarı
/// (<see cref="Scope"/>, <see cref="Partition"/>, <see cref="Kind"/>, <see cref="WindowStart"/>, <see cref="WindowSeconds"/>)'tır.
/// </summary>
public sealed record CounterDelta
{
    /// <summary>Sayacın kapsamı (ör. <c>p/&lt;id&gt;/&lt;id&gt;</c>); karakter kümesi <see cref="CounterReportRules"/>'tadır.</summary>
    public required string Scope { get; init; }

    /// <summary>Kapsam içindeki bölüm (ör. <c>ip:203.0.113.9</c>); bölümsüz sayaçta null. Boş dize olamaz.</summary>
    public string? Partition { get; init; }

    /// <summary><see cref="CounterKinds"/> değerlerinden biri.</summary>
    public required string Kind { get; init; }

    /// <summary>Pencerenin başlangıcı (Unix saniyesi, UTC); kovada 0.</summary>
    public required long WindowStart { get; init; }

    /// <summary>Pencere uzunluğu (sn): dakika 60, saat 3 600, gün 86 400, ay o takvim ayı, kayan pencere W; kovada 0.</summary>
    public required long WindowSeconds { get; init; }

    /// <summary>Bu gönderimin artışı; 1..<see cref="SyncProtocol.MaxCounterDelta"/>.</summary>
    public required long Delta { get; init; }

    /// <summary>Satırın silinebileceği an (Unix saniyesi, UTC).</summary>
    public required long ExpiresAt { get; init; }
}

/// <summary>
/// <c>POST counters</c> isteği: Worker süreci ve ortam başına rastgele <see cref="Epoch"/>, gönderim başına
/// <see cref="Seq"/> ve girişler. Onaylanmayan gönderim aynı epoch, seq ve girişlerle yeniden gönderilir.
/// </summary>
public sealed record CounterReport
{
    /// <summary>32 küçük harf hex.</summary>
    public required string Epoch { get; init; }

    /// <summary>Epoch içindeki gönderim sırası; 1'den başlar.</summary>
    public required long Seq { get; init; }

    public required IReadOnlyList<CounterDelta> Entries { get; init; }
}

/// <summary><c>counters</c> yanıtında bir anahtarın küresel toplamı (ortamın bütün Worker'ları).</summary>
public sealed record CounterTotal
{
    public required string Scope { get; init; }

    public string? Partition { get; init; }

    public required string Kind { get; init; }

    public required long WindowStart { get; init; }

    public required long WindowSeconds { get; init; }

    public required long Total { get; init; }
}

/// <summary>
/// <c>counters</c> 200 yanıtı: kalıcı onay ve toplamlar. <see cref="AppliedSeq"/>, CP'nin bu epoch için kalıcı olarak
/// uyguladığı son seq'tir. <see cref="Totals"/> yalnız gönderilen ve uygulanan anahtarları taşır.
/// </summary>
public sealed record CounterAck
{
    public required string Epoch { get; init; }

    public required long AppliedSeq { get; init; }

    public required IReadOnlyList<CounterTotal> Totals { get; init; }
}

/// <summary><see cref="CounterDelta.Kind"/> ve <see cref="CounterTotal.Kind"/> değerleri.</summary>
public static class CounterKinds
{
    public const string TokenBucket = "token_bucket";
    public const string FixedWindow = "fixed_window";
    public const string SlidingWindow = "sliding_window";

    /// <summary>Tüm türler, bu sırayla.</summary>
    public static IReadOnlyList<string> All { get; } = [TokenBucket, FixedWindow, SlidingWindow];
}
