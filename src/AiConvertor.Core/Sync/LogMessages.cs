namespace AiConvertor.Core.Sync;

// Trafik logu gönderiminin mesajları (docs/senkron-protokolu.md "Log gönderimi", K-036). JSON snake_case'tir, null alanlar
// yazılmaz. CP SyncJsonContext.Default ile katı, istemci SyncJsonContext.Client ile gevşek okur. Alanlar kapalı kümedir:
// sorgu dizesi, başlık ve gövde taşınmaz. ToString yalnız tip adını yazar; kayıt istemcinin denetlediği değerleri taşır ve
// log satırına alan değeri sızmaz. Kurallar TrafficLogRules'tadır.

/// <summary><c>POST /internal/logs/v1/batch</c> gövdesi: 1..<see cref="SyncProtocol.MaxLogRecordsPerBatch"/> kayıt.</summary>
public sealed record TrafficLogBatch
{
    public required IReadOnlyList<TrafficLogMessage> Records { get; init; }

    public override string ToString() => nameof(TrafficLogBatch);
}

/// <summary>Bir trafik isteğinin ya da kimlik ucu isteğinin kaydı; istek yanıt bittikten sonra yazılır.</summary>
public sealed record TrafficLogMessage
{
    /// <summary>İsteğin başladığı an: Unix milisaniyesi (UTC).</summary>
    public required long At { get; init; }

    /// <summary>İsteğin işlendiği snapshot revizyonu; kimlik ucu isteğinde etkin revizyon.</summary>
    public required long Revision { get; init; }

    /// <summary>Proxy kimliği; kimlik ucu isteğinde ve proxy eşleşmeyen istekte null.</summary>
    public string? ProxyId { get; init; }

    public required string Method { get; init; }

    /// <summary>Sorgu dizesi olmadan istek yolu; asterisk-form istekte <c>*</c>.</summary>
    public required string Path { get; init; }

    /// <summary>İstemciye yazılan son HTTP durum kodu.</summary>
    public required int Status { get; init; }

    /// <summary>Toplam süre (milisaniye, ondalık).</summary>
    public required double DurationMs { get; init; }

    /// <summary>İstemcinin adresi (metin); bilinmiyorsa null.</summary>
    public string? ClientIp { get; init; }

    public required string CorrelationId { get; init; }

    /// <summary>W3C trace id: 32 küçük harf hex.</summary>
    public required string TraceId { get; init; }

    /// <summary>Ürün hata kodu (<c>ERR-</c> ve 3 rakam); hatasız istekte null.</summary>
    public string? ErrorCode { get; init; }

    public string? ConsumerId { get; init; }

    public string? CredentialId { get; init; }

    public string? AuthMethod { get; init; }

    public string? ProxyKeyClientId { get; init; }

    /// <summary>İzleme kaydı; yalnız izlenen istekte vardır.</summary>
    public TraceMessage? Trace { get; init; }

    public override string ToString() => nameof(TrafficLogMessage);
}

/// <summary>
/// İzlenen bir isteğin span'leri, yazım sırasıyla. <see cref="Truncated"/>: span sınırı
/// (<see cref="SyncProtocol.MaxTraceSpans"/>) aşıldı ve fazlası yazılmadı.
/// </summary>
public sealed record TraceMessage
{
    public required IReadOnlyList<TraceSpanMessage> Spans { get; init; }

    public required bool Truncated { get; init; }

    public override string ToString() => nameof(TraceMessage);
}

/// <summary>
/// İzleme kaydının bir span'i: tür, politika, istek başlangıcına göre başlangıç ve süre (mikro saniye), sonuç ve atlama
/// nedeni. Değer kümeleri <see cref="TrafficLogRules"/>'tadır.
/// </summary>
public sealed record TraceSpanMessage
{
    public required string Kind { get; init; }

    public string? PolicyId { get; init; }

    public string? PolicyType { get; init; }

    public required long StartMicroseconds { get; init; }

    public required long DurationMicroseconds { get; init; }

    public required string Outcome { get; init; }

    /// <summary>Yalnız <c>skipped</c> sonucunda vardır.</summary>
    public string? SkipReason { get; init; }

    /// <summary>Deneme numarası (1'den başlar); yalnız denemeye bağlı span'de vardır.</summary>
    public int? Attempts { get; init; }

    public override string ToString() => nameof(TraceSpanMessage);
}
