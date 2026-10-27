using System.Buffers;

namespace AiConvertor.Core.Sync;

/// <summary>
/// Sayaç gönderiminin kurallarının tek kaynağı (docs/senkron-protokolu.md "Sayaç birleştirme", K-024): yapısal kural
/// (CP ihlalde 400 döner), girişin zamana bağlı uygulanabilirliği (CP uygulanamaz girişi atlar) ve birleştirilebilir
/// anahtar (Gateway uymayan anahtarı yalnız yerel sayar). Null argüman dışında istisna fırlatılmaz.
/// </summary>
public static class CounterReportRules
{
    // JSON kodlayıcının kaçışlamadığı ASCII alt kümesi: en kötü gönderim de 1 MiB'ın altında kalır.
    private static readonly SearchValues<char> KeyChars = SearchValues.Create(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~:/@*!(),;=[]");

    private static readonly SearchValues<char> EpochChars = SearchValues.Create("0123456789abcdef");

    /// <summary>
    /// Saatten bağımsız yapısal kurallar: epoch 32 karakter <c>[0-9a-f]</c>; seq ≥ 1; 1..1 024 giriş ve null giriş yok;
    /// her girişte anahtar kuralı (<see cref="IsMergeableKey"/>), bilinen tür, türe uygun pencere, delta
    /// 1..<see cref="SyncProtocol.MaxCounterDelta"/>, <c>expires_at</c> ≥ 0; anahtar raporda tekil.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="report"/> null.</exception>
    public static bool IsValid(CounterReport report)
    {
        ArgumentNullException.ThrowIfNull(report);

        // Katı okuma required alanların null'ını reddeder, ama kodda kurulan kayıtta null olabilir; istisna yerine false.
        if (!IsEpoch(report.Epoch)
            || report.Seq < 1
            || report.Entries is not { Count: >= 1 and <= SyncProtocol.MaxCounterEntriesPerReport } entries)
        {
            return false;
        }

        var keys = new HashSet<(string, string?, string, long, long)>(entries.Count);
        foreach (var entry in entries)
        {
            // "entries":[null] katı okumadan geçer (öğe null'ı zorlanmaz); burada reddedilir.
            if (entry is null
                || !IsValidEntry(entry)
                || !keys.Add((entry.Scope, entry.Partition, entry.Kind, entry.WindowStart, entry.WindowSeconds)))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Zamana bağlı kural (Unix saniyesiyle): <paramref name="now"/> &lt; <c>expires_at</c> ≤ now +
    /// <see cref="SyncProtocol.MaxCounterExpiry"/>; pencerelerde <c>window_start</c> ≤ now +
    /// <see cref="SyncProtocol.CounterClockSkewAllowance"/>. CP uygulanamaz girişi atlar, raporu reddetmez.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="entry"/> null.</exception>
    public static bool IsApplicable(CounterDelta entry, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(entry);

        var seconds = now.ToUnixTimeSeconds();
        if (entry.ExpiresAt <= seconds
            || entry.ExpiresAt > seconds + (long)SyncProtocol.MaxCounterExpiry.TotalSeconds)
        {
            return false;
        }

        // Kovada pencere yoktur (window_start 0); diğer her tür pencere sayılır.
        return string.Equals(entry.Kind, CounterKinds.TokenBucket, StringComparison.Ordinal)
            || entry.WindowStart <= seconds + (long)SyncProtocol.CounterClockSkewAllowance.TotalSeconds;
    }

    /// <summary>
    /// Kapsam 1..<see cref="SyncProtocol.MaxCounterKeyLength"/> karakterdir ve her karakteri ASCII harf, rakam ya da
    /// <c>- . _ ~ : / @ * ! ( ) , ; = [ ]</c>'dir. Bölüm null olabilir; değilse aynı kurala uyar.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="scope"/> null.</exception>
    public static bool IsMergeableKey(string scope, string? partition)
    {
        ArgumentNullException.ThrowIfNull(scope);
        return IsKey(scope) && (partition is null || IsKey(partition));
    }

    private static bool IsValidEntry(CounterDelta entry)
    {
        if (entry.Scope is null
            || !IsKey(entry.Scope)
            || (entry.Partition is not null && !IsKey(entry.Partition))
            || entry.Delta is < 1 or > SyncProtocol.MaxCounterDelta
            || entry.ExpiresAt < 0)
        {
            return false;
        }

        return entry.Kind switch
        {
            CounterKinds.TokenBucket => entry.WindowStart == 0 && entry.WindowSeconds == 0,
            CounterKinds.FixedWindow or CounterKinds.SlidingWindow =>
                entry.WindowStart >= 0 && entry.WindowSeconds is >= 1 and <= SyncProtocol.MaxCounterWindowSeconds,
            _ => false,
        };
    }

    private static bool IsKey(string value) =>
        value.Length is >= 1 and <= SyncProtocol.MaxCounterKeyLength && !value.AsSpan().ContainsAnyExcept(KeyChars);

    private static bool IsEpoch(string? value) =>
        value is { Length: SyncProtocol.CounterEpochLength } && !value.AsSpan().ContainsAnyExcept(EpochChars);
}
