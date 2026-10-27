using System.Net;
using System.Net.Sockets;
using AiConvertor.ControlPlane.Http;

namespace AiConvertor.ControlPlane.Access;

/// <summary>
/// Giriş kısıtlaması (K-025): sayaç ve kilit (kullanıcı, istemci anahtarı) başınadır. Aynı anahtardan art arda
/// <see cref="MaxFailures"/> başarısız girişten sonra, son hatanın anından itibaren <see cref="LockDuration"/> boyunca o
/// çift kilitlidir; kilitliyken doğru parola da reddedilir, başka anahtarlar etkilenmez. Kilitsiz giriş son hatasından
/// <see cref="LockDuration"/> sonra, kilitli giriş kilidin bitişinde silinir. Kullanıcı başına en çok
/// <see cref="MaxKeysPerUser"/> anahtar izlenir; yuvalar doluyken gelen yeni anahtar <see cref="OverflowKey"/>'i paylaşır.
/// <see cref="LoopbackKey"/> tavana sayılmaz ve taşmaya düşmez; yerel kurtarma yolu budur. Yalnız var olan kullanıcılar
/// izlenir; bellek en çok kullanıcı sayısı × (<see cref="MaxKeysPerUser"/> + 2) giriştir. Zaman DI'daki
/// <see cref="TimeProvider"/>'dan okunur.
/// </summary>
internal sealed class LoginThrottle(TimeProvider time)
{
    internal const int MaxFailures = 5;
    internal const int MaxKeysPerUser = 1024;
    internal const string LoopbackKey = "loopback";
    internal const string OverflowKey = "overflow";
    internal const string UnknownKey = "unknown";

    internal static readonly TimeSpan LockDuration = TimeSpan.FromSeconds(300);

    private readonly Lock _lock = new();
    private readonly Dictionary<string, Dictionary<string, Entry>> _users = new(StringComparer.Ordinal);

    /// <summary>
    /// Bağlantının uzak adresinden istemci anahtarı: loopback (127.0.0.0/8, <c>::1</c> ve eşlenmiş biçimleri)
    /// <see cref="LoopbackKey"/>; IPv4 ve IPv4'e eşlenmiş IPv6 adres metni; diğer IPv6 <c>/64</c> önek metni (ör.
    /// <c>2001:db8:1:2::/64</c>, <see cref="ClientAddress.Partition"/>); null <see cref="UnknownKey"/>. İletilen başlıklar
    /// hiçbir zaman okunmaz.
    /// </summary>
    public static string ClientKey(IPAddress? remote) => ClientKey(remote, null);

    /// <summary>
    /// <see cref="ClientKey(IPAddress?)"/> kuralı; ek olarak <paramref name="remote"/> bağlantının yerel adresine
    /// (<paramref name="local"/>) eşitse (<see cref="ClientAddress.SameHost"/>) <see cref="LoopbackKey"/>. Aynı makineden
    /// gelen bağlantı, dinleyici loopback dışı bir IP'ye bağlı olsa da yerel kurtarma yolunu kullanır.
    /// </summary>
    /// <remarks>
    /// Kurulmuş bir TCP bağlantısının kaynak adresi, yol üstünde olmayan bir saldırganca sunucunun kendi adresi olarak
    /// taklit edilemez: SYN-ACK sunucunun kendisine gider. Aynı makinedeki ters vekil bu adresten bağlanırsa bütün
    /// istemciler <see cref="LoopbackKey"/>'i paylaşır (docs/yonetim-api.md "Ters vekil notu").
    /// </remarks>
    public static string ClientKey(IPAddress? remote, IPAddress? local)
    {
        if (remote is null)
        {
            return UnknownKey;
        }

        var address = remote.IsIPv4MappedToIPv6 ? remote.MapToIPv4() : remote;
        if (IPAddress.IsLoopback(address) || ClientAddress.SameHost(address, local))
        {
            return LoopbackKey;
        }

        return address.AddressFamily == AddressFamily.InterNetwork
            ? address.ToString()
            : ClientAddress.Partition(address).ToString() + "/64";
    }

    /// <summary>
    /// Çift kilitliyse kilidin kalan süresi; değilse null. İzlenmeyen anahtar, yuvalar doluysa taşma anahtarının
    /// kilidini görür. Süresi dolan giriş silinir.
    /// </summary>
    public TimeSpan? LockedFor(string user, string clientKey)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentException.ThrowIfNullOrEmpty(clientKey);
        var now = time.GetUtcNow();
        lock (_lock)
        {
            if (!_users.TryGetValue(user, out var entries))
            {
                return null;
            }

            TimeSpan? remaining = null;
            if (EffectiveKey(entries, clientKey, now) is { } key && entries.TryGetValue(key, out var entry))
            {
                if (Expired(entry, now))
                {
                    entries.Remove(key);
                }
                else if (entry.LockedUntil is { } until)
                {
                    remaining = until - now;
                }
            }

            if (entries.Count == 0)
            {
                _users.Remove(user);
            }

            return remaining;
        }
    }

    /// <summary>
    /// Başarısız girişi çiftin sayacına (yuvalar doluysa taşma anahtarına) işler; <see cref="MaxFailures"/>. hatada
    /// kilidi başlatır. Süresi dolmuş sayaç sıfırdan başlar.
    /// </summary>
    public void RecordFailure(string user, string clientKey)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentException.ThrowIfNullOrEmpty(clientKey);
        var now = time.GetUtcNow();
        lock (_lock)
        {
            if (!_users.TryGetValue(user, out var entries))
            {
                entries = new Dictionary<string, Entry>(StringComparer.Ordinal);
                _users.Add(user, entries);
            }

            var key = EffectiveKey(entries, clientKey, now) ?? clientKey;
            if (!entries.TryGetValue(key, out var entry) || Expired(entry, now))
            {
                entry = new Entry();
                entries[key] = entry;
            }

            entry.Failures++;
            entry.LastFailure = now;
            if (entry.Failures >= MaxFailures)
            {
                entry.LockedUntil = now + LockDuration;
            }
        }
    }

    /// <summary>
    /// Başarılı girişte yalnız bu çiftin sayacını siler. Taşma anahtarı paylaşıldığı için bir istemcinin başarısı onu
    /// sıfırlamaz; aksi halde başka adreslerin hataları da silinirdi.
    /// </summary>
    public void Reset(string user, string clientKey)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentException.ThrowIfNullOrEmpty(clientKey);
        if (string.Equals(clientKey, OverflowKey, StringComparison.Ordinal))
        {
            return;
        }

        lock (_lock)
        {
            if (_users.TryGetValue(user, out var entries) && entries.Remove(clientKey) && entries.Count == 0)
            {
                _users.Remove(user);
            }
        }
    }

    /// <summary>Kullanıcı için izlenen giriş sayısı (taşma ve loopback dahil). Yalnız testler.</summary>
    internal int TrackedEntries(string user)
    {
        lock (_lock)
        {
            return _users.TryGetValue(user, out var entries) ? entries.Count : 0;
        }
    }

    /// <summary>Anahtarın kullanılacak girişi: izleniyorsa kendisi, yuva varsa kendisi (null: henüz yok), yoksa taşma.</summary>
    private static string? EffectiveKey(Dictionary<string, Entry> entries, string clientKey, DateTimeOffset now)
    {
        if (entries.ContainsKey(clientKey) || string.Equals(clientKey, LoopbackKey, StringComparison.Ordinal))
        {
            return clientKey;
        }

        if (string.Equals(clientKey, OverflowKey, StringComparison.Ordinal))
        {
            return OverflowKey;
        }

        if (RegularCount(entries) < MaxKeysPerUser)
        {
            return null;
        }

        // Yuvalar dolu: önce süresi dolanlar silinir; yine doluysa yeni anahtar taşmayı paylaşır.
        List<string>? expired = null;
        foreach (var (key, entry) in entries)
        {
            if (Expired(entry, now))
            {
                (expired ??= []).Add(key);
            }
        }

        foreach (var key in expired ?? [])
        {
            entries.Remove(key);
        }

        return RegularCount(entries) < MaxKeysPerUser ? null : OverflowKey;
    }

    private static int RegularCount(Dictionary<string, Entry> entries) =>
        entries.Count
        - (entries.ContainsKey(LoopbackKey) ? 1 : 0)
        - (entries.ContainsKey(OverflowKey) ? 1 : 0);

    // Kilitli giriş kilidin bitişinde, kilitsiz giriş son hatasından LockDuration sonra (kayan pencere) biter.
    private static bool Expired(Entry entry, DateTimeOffset now) =>
        now >= (entry.LockedUntil ?? entry.LastFailure + LockDuration);

    private sealed class Entry
    {
        public int Failures { get; set; }

        public DateTimeOffset LastFailure { get; set; }

        public DateTimeOffset? LockedUntil { get; set; }
    }
}
