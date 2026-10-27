namespace AiConvertor.Agent.Sync;

/// <summary>
/// Senkron bağlantı göstergesinin (<c>aiconvertor.agent.sync.connected</c>) ve bağlantı olaylarının
/// (<c>SyncConnected</c>, <c>SyncDisconnected</c>) tek yazarı ve tek kilidi. Bağlanma, trafik döneminin iptaliyle aynı
/// kilittedir: <see cref="Disconnect"/> göstergeyi 0 yapıp dönemi kilit içinde iptal eder, <see cref="TryConnect"/>
/// belirteci kilit içinde denetler. Böylece dönemin durduğunu gören göstergeyi 0 görür; durmadan sonra geç dönen bir
/// yanıt göstergeyi 1 yapamaz ve <c>SyncConnected</c> üretemez (<c>WorkerAgent</c>'ın oturum durdurma ve duraklatma
/// değişmezleri). Olay aynı aktarım ya da aynı neden için yinelenmez.
/// </summary>
internal sealed class SyncConnectionState
{
    private readonly Lock _lock = new();
    private readonly AgentMetrics _metrics;
    private readonly AgentEvents _events;

    // Son bildirilen durum: (true, aktarım) ya da (false, neden); "bağlı değil" (dönem başı) null'dır.
    private (bool Connected, string Name)? _state;

    /// <param name="metrics">Göstergenin sahibi.</param>
    /// <param name="events">Bağlantı olaylarının alıcısı.</param>
    internal SyncConnectionState(AgentMetrics metrics, AgentEvents events)
    {
        ArgumentNullException.ThrowIfNull(metrics);
        ArgumentNullException.ThrowIfNull(events);
        _metrics = metrics;
        _events = events;
    }

    /// <summary>
    /// Bağlantı kuruldu: <paramref name="token"/> (dönemin belirteci) iptal edilmemişse gösterge 1 olur ve aktarım
    /// değiştiyse <c>SyncConnected(transport)</c> kilit içinde üretilir; true döner. İptal edilmişse hiçbir şey yapılmaz ve
    /// false döner (çağıran iptal istisnasıyla çıkar).
    /// </summary>
    internal bool TryConnect(CancellationToken token, string transport)
    {
        ArgumentNullException.ThrowIfNull(transport);
        lock (_lock)
        {
            if (token.IsCancellationRequested)
            {
                return false;
            }

            SetSyncConnected(true);
            if (_state is (true, var name) && string.Equals(name, transport, StringComparison.Ordinal))
            {
                return true;
            }

            _state = (true, transport);
            _events.SyncConnected(transport);
            return true;
        }
    }

    /// <summary>
    /// Bağlantı koptu: gösterge 0 olur ve neden değiştiyse <c>SyncDisconnected(reason)</c> kilit içinde üretilir.
    /// <paramref name="token"/> (dönemin belirteci) iptal edilmişse hiçbir şey yapılmaz: dönemi durduran yazım göstergeyi
    /// zaten 0 yaptı ve durumu sıfırladı; durmadan sonra geç dönen yanıt (ör. HTTP/1.1'in <c>http2_required</c>'ı) olay
    /// üretmez. Varsayılan belirteç iptal edilmez (döngü hatası: döngü çalışmıyorken çağrılır).
    /// </summary>
    internal void MarkDisconnected(string reason, CancellationToken token = default)
    {
        ArgumentNullException.ThrowIfNull(reason);
        lock (_lock)
        {
            if (token.IsCancellationRequested)
            {
                return;
            }

            SetSyncConnected(false);
            if (_state is (false, var name) && string.Equals(name, reason, StringComparison.Ordinal))
            {
                return;
            }

            _state = (false, reason);
            _events.SyncDisconnected(reason);
        }
    }

    /// <summary>
    /// Dönem durur (oturumun durdurulması, duraklatma, dönem ya da oturum sonu): kilit içinde önce gösterge 0 olur, sonra
    /// <paramref name="cancel"/> çağrılır; durum "bağlı değil"e döner ve sonraki dönemin ilk bağlantısı olay üretir. Olay
    /// üretilmez.
    /// </summary>
    internal void Disconnect(Action? cancel)
    {
        lock (_lock)
        {
            SetSyncConnected(false);
            cancel?.Invoke();
            _state = null;
        }
    }

    /// <summary>Son bildirilen bağlantı <paramref name="transport"/> aktarımıyla kuruluysa true.</summary>
    internal bool IsConnectedVia(string transport)
    {
        lock (_lock)
        {
            return _state is (true, var name) && string.Equals(name, transport, StringComparison.Ordinal);
        }
    }

    // Göstergenin tek yazımı; kilit içinde çağrılır.
    private void SetSyncConnected(bool connected) => _metrics.SyncConnected = connected ? 1 : 0;
}
