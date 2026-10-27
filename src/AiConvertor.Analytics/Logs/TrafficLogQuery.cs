using System.Text;
using AiConvertor.Core.Sync;

namespace AiConvertor.Analytics.Logs;

/// <summary>
/// Log araması (FR-11.2 çekirdeği; docs/gozlemlenebilirlik.md "Log deposu"). Süzgeçler ordinal tam eşitliktir ve VE ile
/// birleşir; null süzgeç uygulanmaz. Zaman süzgeci kaydın <c>at</c> değerine uygulanır: <see cref="From"/> dahil,
/// <see cref="To"/> hariç. Sınırlar <see cref="ITrafficLogStore.SearchAsync"/>'te denetlenir. Sıra (K-036 (d) 2026-10-22
/// eki): metinsiz arama <c>(at, id)</c> azalandır, yani en yeni kayıt önce; eşit <c>at</c>'te id azalandır. (at, id) kesin
/// bir toplam sıradır; bu yüzden <see cref="BeforeId"/> sayfaları ayrıktır. <see cref="Text"/> verilince sıra id
/// azalandır (alım sırasının tersi).
/// </summary>
/// <remarks>
/// <see cref="Text"/> sağlayıcıdan bağımsız bir belirteç tümceciğidir: Unicode büyük/küçük harf katlanır; aksan kaldırma
/// ve kök bulma yoktur; tırnak, yıldız ve öteki işleçler harfiyen aranır. Metinde harf ya da rakam yoksa
/// (<see cref="Rune.IsLetterOrDigit(Rune)"/>) arama çalışmaz ve boş liste döner. <c>ToString</c> yalnız tip adını yazar;
/// sorgu istemci adresi ve tüketici kimliği taşıyabilir.
/// </remarks>
public sealed record TrafficLogQuery
{
    /// <summary><see cref="Limit"/>'in en büyük değeri.</summary>
    public const int MaxLimit = 1_000;

    /// <summary><see cref="Limit"/>'in varsayılanı.</summary>
    public const int DefaultLimit = 100;

    /// <summary><see cref="Text"/>'in en büyük uzunluğu (UTF-16 karakter).</summary>
    public const int MaxTextLength = 256;

    /// <summary>Ortam; boş olamaz. Kayıtlar ortamlar arasında karışmaz (MR-4).</summary>
    public required string Environment { get; init; }

    /// <summary>Alt zaman sınırı (dahil).</summary>
    public DateTimeOffset? From { get; init; }

    /// <summary>Üst zaman sınırı (hariç).</summary>
    public DateTimeOffset? To { get; init; }

    public string? ProxyId { get; init; }

    public int? Status { get; init; }

    public string? Method { get; init; }

    public string? ConsumerId { get; init; }

    public string? CorrelationId { get; init; }

    public string? TraceId { get; init; }

    public string? ClientIp { get; init; }

    public string? ErrorCode { get; init; }

    /// <summary>Tam metin: 1–<see cref="MaxTextLength"/> karakter; <c>path</c>, <c>error_code</c>, <c>proxy_id</c> ve
    /// <c>consumer_id</c> kolonlarında aranır.</summary>
    public string? Text { get; init; }

    /// <summary>
    /// Sayfalama: önceki sayfanın son kaydının id'si; en az 1. Metinsiz aramada depo bu kaydın <c>at</c>'ini okur ve
    /// <c>(at, id)</c> sırasında ondan sonra gelen kayıtları döndürür; kayıt bu ortamda yoksa (başka ortamın id'si dahil)
    /// sonuç boştur. <see cref="Text"/> verilince yalnız id'si bundan küçük kayıtlar döner (hariç).
    /// </summary>
    public long? BeforeId { get; init; }

    /// <summary>En çok dönen kayıt: 1–<see cref="MaxLimit"/>.</summary>
    public int Limit { get; init; } = DefaultLimit;

    public override string ToString() => nameof(TrafficLogQuery);

    /// <summary>Sınırları denetler.</summary>
    /// <exception cref="ArgumentException">Boş ortam.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Limit, metin uzunluğu ya da <see cref="BeforeId"/> sınır dışı.</exception>
    internal void Validate()
    {
        ArgumentException.ThrowIfNullOrEmpty(Environment);
        ArgumentOutOfRangeException.ThrowIfLessThan(Limit, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(Limit, MaxLimit);
        if (Text is { } text)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(text.Length, 1, nameof(Text));
            ArgumentOutOfRangeException.ThrowIfGreaterThan(text.Length, MaxTextLength, nameof(Text));
        }

        if (BeforeId is { } before)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(before, 1, nameof(BeforeId));
        }
    }

    /// <summary>Metinde FTS belirteci olabilecek bir harf ya da rakam var mı.</summary>
    internal static bool HasToken(string text)
    {
        foreach (var rune in text.EnumerateRunes())
        {
            if (Rune.IsLetterOrDigit(rune))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// FTS5 tümceciği: çift tırnaklar ikilenir ve değer tırnak içine alınır. Tırnak içinde FTS5 işleç tanımaz; metni
    /// belirteçleyici böler.
    /// </summary>
    /// <remarks>
    /// FTS5 MATCH değerini C dizesi olarak okur: NUL (U+0000) dizeyi keser, kapanış tırnağı kaybolur ve sorgu SQLite
    /// hatası verir. unicode61 NUL'u zaten ayraç sayar; boşlukla değiştirmek anlamı korur ve hatayı önler.
    /// </remarks>
    internal static string ToPhrase(string text) =>
        string.Concat(
            "\"",
            text.Replace('\0', ' ').Replace("\"", "\"\"", StringComparison.Ordinal),
            "\"");
}

/// <summary>Depodaki bir trafik logu kaydı: alım sırasındaki id, ortam, gönderen Worker ve kayıt (iz dahil).</summary>
public sealed record StoredTrafficLog(long Id, string Environment, string WorkerId, TrafficLogMessage Message)
{
    public override string ToString() => nameof(StoredTrafficLog);
}
