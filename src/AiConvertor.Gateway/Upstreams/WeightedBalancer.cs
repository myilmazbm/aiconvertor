namespace AiConvertor.Gateway.Upstreams;

/// <summary>
/// Ağırlıklı seçim (nginx smooth weighted round robin). Seçim dizisi kurulumda bir kez <see cref="BuildSequence"/> ile
/// üretilir; <see cref="Next"/> diziyi <see cref="RoundRobinBalancer"/>'daki gibi atomik bir sayaçla dolaşır. Böylece
/// istek yolunda kilit ve ağırlık hesabı yoktur, eşzamanlı çağrılar da her turda ağırlıkları tam tutturur.
/// </summary>
internal sealed class WeightedBalancer : ILoadBalancer
{
    internal const int MaxTargets = 64;
    internal const int MaxWeight = 1000;

    private readonly byte[] _sequence;
    private readonly int _startOffset;
    private long _counter;

    /// <param name="sequence"><see cref="BuildSequence"/> çıktısı; boş olamaz. Dizi kopyalanmaz, sahipliği devralınır.</param>
    /// <param name="startOffset">İlk <see cref="Next"/> çağrısının okuyacağı dizi konumu; [0, dizi uzunluğu) aralığında.</param>
    public WeightedBalancer(byte[] sequence, int startOffset)
    {
        ArgumentNullException.ThrowIfNull(sequence);
        ArgumentOutOfRangeException.ThrowIfZero(sequence.Length, nameof(sequence));
        ArgumentOutOfRangeException.ThrowIfNegative(startOffset);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(startOffset, sequence.Length);
        _sequence = sequence;
        _startOffset = startOffset;
    }

    public int Next()
    {
        var n = Interlocked.Increment(ref _counter) - 1;
        return _sequence[(int)((ulong)(_startOffset + n) % (ulong)_sequence.Length)];
    }

    /// <summary>
    /// Bir turluk seçim dizisini üretir: ağırlıklar EBOB'larına bölünür, dizi uzunluğu Σw/EBOB olur ve her hedef dizide
    /// ağırlığı/EBOB kadar geçer. Hedef sayısı 1–64, ağırlık 1–1000 olmalıdır; aksi halde
    /// <see cref="ArgumentException"/> fırlatılır. Bu sınırlarla dizi en çok 64 000 bayttır ve Large Object Heap
    /// eşiğinin (85 000 bayt) altında kalır.
    /// </summary>
    internal static byte[] BuildSequence(IReadOnlyList<int> weights)
    {
        ArgumentNullException.ThrowIfNull(weights);
        var count = weights.Count;
        if (count is 0 or > MaxTargets)
        {
            throw new ArgumentException("Target count must be between 1 and 64.", nameof(weights));
        }

        var gcd = 0;
        for (var i = 0; i < count; i++)
        {
            var weight = weights[i];
            if (weight is < 1 or > MaxWeight)
            {
                throw new ArgumentException("Every weight must be between 1 and 1000.", nameof(weights));
            }

            gcd = Gcd(gcd, weight);
        }

        var reduced = new int[count];
        var total = 0;
        for (var i = 0; i < count; i++)
        {
            reduced[i] = weights[i] / gcd;
            total += reduced[i];
        }

        // Smooth WRR: her adımda current'a ağırlık eklenir, en büyüğü seçilir (eşitlikte küçük indeks) ve seçilenden
        // toplam düşülür. Seçimler tura yayılır; bir hedefin ardışık seçimleri kümelenmez.
        var sequence = new byte[total];
        var current = new int[count];
        for (var step = 0; step < total; step++)
        {
            var best = 0;
            for (var i = 0; i < count; i++)
            {
                current[i] += reduced[i];
                if (current[i] > current[best])
                {
                    best = i;
                }
            }

            current[best] -= total;
            sequence[step] = (byte)best;
        }

        return sequence;
    }

    private static int Gcd(int a, int b)
    {
        while (b != 0)
        {
            (a, b) = (b, a % b);
        }

        return a;
    }
}
