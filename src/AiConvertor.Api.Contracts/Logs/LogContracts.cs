namespace AiConvertor.Api.Contracts.Logs;

// Trafik logu araması (FR-11.2 çekirdeği, K-036 (d)): kayıt Worker'ın gönderdiği alanları (docs/senkron-protokolu.md
// "TrafficLogMessage") ve kontrol düzleminin eklediği id, ortam ve Worker'ı taşır. ToString yalnız tip adını yazar:
// kayıt istemci adresi ve tüketici kimliği taşır, log satırına sızmaz.

/// <summary>
/// <c>GET /v1/environments/{environment}/logs</c> yanıtı: kayıtlar <c>(at, id)</c> azalan (en yeni kayıt önce); <c>q</c>
/// verilince id azalan (en yeni alım önce).
/// </summary>
public sealed record TrafficLogList
{
    public required IReadOnlyList<TrafficLogItem> Items { get; init; }

    public override string ToString() => nameof(TrafficLogList);
}

/// <summary>Log deposundaki bir trafik isteği kaydı.</summary>
public sealed record TrafficLogItem
{
    /// <summary>
    /// Alım sırası; <c>before</c> sayfalaması bu değerle yapılır: sonraki sayfa için son öğenin id'si verilir. Metinsiz
    /// aramada sunucu bu kaydın <c>at</c>'ini okur ve <c>(at, id)</c> sırasında ondan sonra gelenleri döndürür; kayıt bu
    /// ortamda yoksa sonuç boştur. <c>q</c> verilince yalnız id'si küçük kayıtlar döner. Taşınabilir garanti: id yeniden
    /// kullanılmaz (budanan ya da silinen kaydın id'si yeniden verilmez) ve (at, id) kesin bir toplam sıradır, bu yüzden
    /// <c>before</c> sayfaları ayrıktır. MVP garantisi: log deposu tek yazıcılıdır ve id sırası görünürlük sırasıdır
    /// (docs/gozlemlenebilirlik.md "Şema").
    /// </summary>
    public required long Id { get; init; }

    public required string Environment { get; init; }

    /// <summary>Kaydı gönderen Worker (sertifikasından).</summary>
    public required string WorkerId { get; init; }

    /// <summary>İsteğin başladığı an (UTC, milisaniye hassasiyeti).</summary>
    public required DateTimeOffset At { get; init; }

    public required long Revision { get; init; }

    public string? ProxyId { get; init; }

    public required string Method { get; init; }

    /// <summary>Sorgu dizesi olmadan istek yolu.</summary>
    public required string Path { get; init; }

    public required int Status { get; init; }

    /// <summary>Toplam süre (milisaniye, ondalık).</summary>
    public required double DurationMs { get; init; }

    public string? ClientIp { get; init; }

    public required string CorrelationId { get; init; }

    public required string TraceId { get; init; }

    public string? ErrorCode { get; init; }

    public string? ConsumerId { get; init; }

    public string? CredentialId { get; init; }

    public string? AuthMethod { get; init; }

    public string? ProxyKeyClientId { get; init; }

    /// <summary>İzleme kaydı; yalnız izlenen istekte vardır.</summary>
    public TrafficLogTrace? Trace { get; init; }

    public override string ToString() => nameof(TrafficLogItem);
}

/// <summary>İzlenen isteğin span'leri, yazım sırasıyla; <see cref="Truncated"/>: span sınırı (128) aşıldı.</summary>
public sealed record TrafficLogTrace
{
    public required IReadOnlyList<TrafficLogSpan> Spans { get; init; }

    public required bool Truncated { get; init; }
}

/// <summary>İzleme kaydının bir span'i (docs/gozlemlenebilirlik.md "Span'ler").</summary>
public sealed record TrafficLogSpan
{
    public required string Kind { get; init; }

    public string? PolicyId { get; init; }

    public string? PolicyType { get; init; }

    public required long StartMicroseconds { get; init; }

    public required long DurationMicroseconds { get; init; }

    public required string Outcome { get; init; }

    public string? SkipReason { get; init; }

    public int? Attempts { get; init; }
}
