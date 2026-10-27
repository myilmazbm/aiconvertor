namespace AiConvertor.Gateway.Upstreams;

/// <summary>
/// 100–599 aralığındaki HTTP durum kodlarının değişmez bit kümesi (3M-4). Üç kural bu tipi paylaşır: retry'ın durum kümesi
/// (<see cref="RetryPolicy.Statuses"/>), hata işleme koşulu (<see cref="Forwarding.ErrorCondition"/>) ve devre kesicinin
/// <c>failure_statuses</c>'ı (<see cref="UpstreamRuntime.CircuitFailureStatuses"/>). Derlemede kurulur. Boş küme
/// (<c>default</c>) ayırma yapmaz; üyelik denetimi ayırmasızdır ve aralık dışı kod üye değildir.
/// </summary>
internal readonly struct StatusCodeSet
{
    /// <summary>Kümenin alabileceği en küçük durum kodu.</summary>
    public const int MinStatus = 100;

    /// <summary>Kümenin alabileceği en büyük durum kodu.</summary>
    public const int MaxStatus = 599;

    private const int WordBits = 64;
    private const int WordCount = ((MaxStatus - MinStatus) / WordBits) + 1;

    private readonly ulong[]? _bits;

    private StatusCodeSet(ulong[] bits) => _bits = bits;

    /// <summary>Kümede hiç kod yok.</summary>
    public bool IsEmpty => _bits is null;

    /// <summary>Kod kümede mi; 100–599 dışındaki kod üye değildir.</summary>
    public bool Contains(int status)
    {
        var offset = status - MinStatus;
        return _bits is { } bits
            && (uint)offset <= MaxStatus - MinStatus
            && (bits[offset / WordBits] & (1UL << (offset % WordBits))) != 0;
    }

    /// <summary>Listedeki kodların kümesi; boş liste boş küme verir. Yinelenen kod bir kez sayılır.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Bir kod 100–599 dışında. Doğrulayıcı aralığı garanti eder; buraya
    /// ulaşmak iki kural arasında ayrışma demektir.</exception>
    public static StatusCodeSet Create(IReadOnlyList<int> statuses)
    {
        ArgumentNullException.ThrowIfNull(statuses);
        if (statuses.Count == 0)
        {
            return default;
        }

        var bits = new ulong[WordCount];
        foreach (var status in statuses)
        {
            Set(bits, status, nameof(statuses));
        }

        return new StatusCodeSet(bits);
    }

    /// <summary><paramref name="min"/> ile <paramref name="max"/> arasındaki (ikisi dahil) kodların kümesi.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Sınırlardan biri 100–599 dışında ya da <paramref name="min"/>
    /// <paramref name="max"/>'tan büyük.</exception>
    public static StatusCodeSet Range(int min, int max)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan(min, max);
        var bits = new ulong[WordCount];
        for (var status = min; status <= max; status++)
        {
            Set(bits, status, nameof(min));
        }

        return new StatusCodeSet(bits);
    }

    private static void Set(ulong[] bits, int status, string paramName)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(status, MinStatus, paramName);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(status, MaxStatus, paramName);
        var offset = status - MinStatus;
        bits[offset / WordBits] |= 1UL << (offset % WordBits);
    }
}
