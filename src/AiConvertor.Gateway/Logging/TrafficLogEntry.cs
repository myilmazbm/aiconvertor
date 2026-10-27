using System.Net;
using AiConvertor.Core.Sync;
using AiConvertor.Gateway.Tracing;
using AiConvertor.Spi.Policies;

namespace AiConvertor.Gateway.Logging;

/// <summary>
/// Bir trafik ya da kimlik ucu isteğinin kuyruktaki kaydı (K-036 (a), (c)). Alan kümesi kapalıdır: başlık, sorgu dizesi
/// ve gövde taşınmaz. Değer tipidir ve istekte zaten var olan nesnelere başvurur; yazım ayırma yapmaz. Dönüşüm
/// (<see cref="TrafficLogMessage"/>) istek yolunun dışında, <see cref="TrafficLogQueue.Take"/>'tedir.
/// </summary>
/// <remarks>
/// Kurucu istemcinin denetlediği iki alanı kayıt kuralına uydurur: boş yol (asterisk-form <c>OPTIONS *</c>) <c>*</c>
/// olur, <see cref="SyncProtocol.MaxLogPathLength"/>'i aşan yol ve <see cref="SyncProtocol.MaxLogMethodLength"/>'i aşan
/// metot <see cref="Truncate"/> ile kesilir. Ayırma yalnız kesmede olur.
/// </remarks>
internal readonly struct TrafficLogEntry
{
    private const string AsteriskPath = "*";

    /// <param name="at">İsteğin başladığı an (<see cref="TimeProvider.GetUtcNow"/>).</param>
    /// <param name="startTimestamp">Girişteki zaman damgası (<see cref="TimeProvider.GetTimestamp"/>).</param>
    /// <param name="endTimestamp">Yanıt bittikten sonraki zaman damgası.</param>
    /// <param name="status">İstemciye yazılan son durum kodu.</param>
    /// <param name="method">İsteğin metodu.</param>
    /// <param name="path">Sorgusuz istek yolu; asterisk-form istekte boş.</param>
    /// <param name="proxyId">Eşleşen rotanın proxy'si; rotasız istekte ve kimlik ucunda null.</param>
    /// <param name="revision">İsteği işleyen snapshot revizyonu; snapshot yoksa 0.</param>
    /// <param name="clientIp">FR-4.7 istemci adresi; bilinmiyorsa <see cref="IPAddress.IPv6None"/> ya da null.</param>
    /// <param name="correlationId">Korelasyon kimliği.</param>
    /// <param name="traceParent">W3C <c>traceparent</c> değeri.</param>
    /// <param name="errorCode">Gateway ya da politika hata yanıtının kodu; yoksa null.</param>
    /// <param name="identity">İsteğin kimliği (SPI 1.5); bağlama yoksa null.</param>
    /// <param name="trace">İsteğin iz kaydı; yalnız izlenen istekte vardır. Kayıt yazıldıktan sonra değişmez.</param>
    public TrafficLogEntry(DateTimeOffset at, long startTimestamp, long endTimestamp, int status, string method,
        string path, string? proxyId, long revision, IPAddress? clientIp, string correlationId, string traceParent,
        string? errorCode, PolicyRequestIdentity? identity, RequestTrace? trace = null)
    {
        At = at;
        StartTimestamp = startTimestamp;
        EndTimestamp = endTimestamp;
        Status = status;
        Method = Truncate(method, SyncProtocol.MaxLogMethodLength);
        Path = path.Length == 0 ? AsteriskPath : Truncate(path, SyncProtocol.MaxLogPathLength);
        ProxyId = proxyId;
        Revision = revision;
        ClientIp = clientIp;
        CorrelationId = correlationId;
        TraceParent = traceParent;
        ErrorCode = errorCode;
        Identity = identity;
        Trace = trace;
    }

    public DateTimeOffset At { get; }

    public long StartTimestamp { get; }

    public long EndTimestamp { get; }

    public int Status { get; }

    public string Method { get; }

    public string Path { get; }

    public string? ProxyId { get; }

    public long Revision { get; }

    public IPAddress? ClientIp { get; }

    public string CorrelationId { get; }

    public string TraceParent { get; }

    public string? ErrorCode { get; }

    public PolicyRequestIdentity? Identity { get; }

    public RequestTrace? Trace { get; }

    /// <summary>
    /// <paramref name="value"/>'yu en çok <paramref name="max"/> UTF-16 birimine keser. Kesme bir vekil çiftini bölmez:
    /// son birim yüksek vekilse o da düşer ve sonuç <c>max - 1</c> birimdir. Sınırı aşmayan değer aynen döner.
    /// </summary>
    /// <remarks>
    /// Tek kalan yüksek vekil geçerli Unicode değildir; kayıt CP'nin katı okumasından geçmeyebilirdi. Emsal
    /// <c>OpenApiEndpointMapper.DeriveName</c>'dir.
    /// </remarks>
    internal static string Truncate(string value, int max) =>
        value.Length <= max ? value : value[..(char.IsHighSurrogate(value[max - 1]) ? max - 1 : max)];
}
