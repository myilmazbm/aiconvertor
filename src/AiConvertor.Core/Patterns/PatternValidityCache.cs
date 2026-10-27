using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;

namespace AiConvertor.Core.Patterns;

/// <summary>
/// Doğrulanmış regex desenlerinin önbelleği (K-020/K-021 eki; M9c planı ONAY-2). Süreç geneli örneğin sahibi snapshot
/// doğrulayıcısıdır (rota desenleri; 9cM-2): kontrol düzleminin dağıtımı ve Worker'ın etkinleştirmesi aynı snapshot
/// denetimi hattından geçer; daha önce doğrulanmış deseni yeniden derlemez. Bu ad alanı yapılandırma ad alanına
/// başvurmaz.
/// <list type="bullet">
/// <item>Anahtar yalnız desen metnidir. Geçerlilik yalnız desene ve <see cref="SafeRegex"/>'in sabit seçeneklerine
/// bağlıdır; ortam, truststore, secret ve fabrika sürümü sonucu değiştirmez.</item>
/// <item>Yalnız geçerli desen saklanır; bilinmeyen desen her zaman doğrulanır (fail-closed). Doğrulayıcı kurucuda
/// bağlanır: çağıran başka bir doğrulayıcıyla "geçerli" yazamaz.</item>
/// <item>Bellek iki kuşakla sınırlıdır. Girdinin maliyeti <see cref="EntryCost"/>'tur; kuşağın maliyet toplamı ve girdi
/// sayısı kurucudaki sınırları aşmaz. Arama önce güncel, sonra önceki kuşağa bakar; önceki kuşaktaki isabet güncele
/// taşınır. Ekleme güncel kuşağın sınırını aşacaksa yeni boş kuşak güncel olur, eski güncel önceki olur, eski önceki
/// düşer.</item>
/// </list>
/// Eşzamanlılık: iki kuşak tek bir değişmez <see cref="GenerationPair"/> nesnesindedir; takas onun başvurusunu
/// <see cref="Interlocked.CompareExchange{T}(ref T, T, T)"/> ile değiştirir. Sayaçlar yalnız başarılı eklemeden sonra
/// artar. Takas yarışı yalnız önbellek kaybıdır: düşen kuşağa yazılan desen sonraki çağrıda yeniden doğrulanır. Sınır
/// denetimi ile ekleme arasında kilit yoktur; eşzamanlı eklemeler kuşak sınırını en çok eşzamanlı ekleyen sayısı kadar
/// girdiyle aşabilir.
/// </summary>
internal sealed class PatternValidityCache
{
    /// <summary>Kuşak başına maliyet sınırı (bayt): 8 MiB (M9c planı K4).</summary>
    internal const long DefaultMaxCostBytes = 8_388_608;

    /// <summary>Kuşak başına girdi sınırı (M9c planı K4).</summary>
    internal const int DefaultMaxEntries = 65_536;

    /// <summary>
    /// Girdi başına sabit yük (bayt): dize başlığı, sözlük düğümü ve kova payı. Gerçek yükü üstten sınırlar: dize
    /// ≤ 2n + 28, düğüm ≈ 40, kova 8 bayt.
    /// </summary>
    internal const int EntryOverheadBytes = 96;

    private readonly Func<string, string?> _validate;
    private readonly long _maxCostBytes;
    private readonly int _maxEntries;
    private GenerationPair _generations = new(new Generation(), new Generation());

    /// <param name="validate">Önbelleğe girmemiş desenin doğrulayıcısı: null geçerli, dize hata iletisidir.</param>
    /// <param name="maxCostBytesPerGeneration">Kuşağın maliyet sınırı (<see cref="EntryCost"/> toplamı).</param>
    /// <param name="maxEntriesPerGeneration">Kuşağın girdi sınırı.</param>
    internal PatternValidityCache(Func<string, string?> validate, long maxCostBytesPerGeneration,
        int maxEntriesPerGeneration)
    {
        ArgumentNullException.ThrowIfNull(validate);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxCostBytesPerGeneration);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxEntriesPerGeneration);
        _validate = validate;
        _maxCostBytes = maxCostBytesPerGeneration;
        _maxEntries = maxEntriesPerGeneration;
    }

    /// <summary>İki kuşağın maliyet toplamı (bayt).</summary>
    internal long CachedCostBytes
    {
        get
        {
            var generations = Generations;
            return generations.Current.CostBytes + generations.Previous.CostBytes;
        }
    }

    /// <summary>İki kuşağın girdi sayısı toplamı. Önceki kuşaktan taşınan desen iki kuşakta da sayılır.</summary>
    internal int CachedEntries
    {
        get
        {
            var generations = Generations;
            return generations.Current.Count + generations.Previous.Count;
        }
    }

    /// <summary>Güncel kuşak çifti (testler kuşakların sayaçlarını ve desenlerini bununla okur).</summary>
    internal GenerationPair Generations => Volatile.Read(ref _generations);

    /// <summary>Desenin maliyeti (bayt): UTF-16 metni ve <see cref="EntryOverheadBytes"/>.</summary>
    internal static long EntryCost(string pattern)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        return 2L * pattern.Length + EntryOverheadBytes;
    }

    /// <summary>Desen iki kuşaktan birindeyse true; önceki kuşaktaki desen taşınmaz.</summary>
    internal bool Contains(string pattern)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        var generations = Generations;
        return generations.Current.Patterns.ContainsKey(pattern) || generations.Previous.Patterns.ContainsKey(pattern);
    }

    /// <summary>
    /// Desen önbellekteyse true döner ve doğrulayıcı çağrılmaz. Değilse doğrulayıcı çağrılır: geçerli desen saklanır ve
    /// true döner; geçersiz desen saklanmaz, <paramref name="error"/> doğrulayıcının iletisidir ve false döner.
    /// </summary>
    internal bool TryValidate(string pattern, [NotNullWhen(false)] out string? error)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        var generations = Generations;
        if (generations.Current.Patterns.ContainsKey(pattern))
        {
            error = null;
            return true;
        }

        if (!generations.Previous.Patterns.ContainsKey(pattern))
        {
            error = _validate(pattern);
            if (error is not null)
            {
                return false;
            }
        }

        Add(pattern);
        error = null;
        return true;
    }

    private void Add(string pattern)
    {
        var cost = EntryCost(pattern);

        // Boş kuşağa da sığmayan desen saklanmaz: takas öteki girdileri boşuna düşürürdü ve döngü bitmezdi.
        if (cost > _maxCostBytes)
        {
            return;
        }

        while (true)
        {
            var generations = Generations;
            var current = generations.Current;
            if (current.Count < _maxEntries && current.CostBytes + cost <= _maxCostBytes)
            {
                current.TryAdd(pattern, cost);
                return;
            }

            // Yarışı kaybeden çağrı yeni çifti okur; kazananın kuşağı da dolduysa yine takas eder.
            Interlocked.CompareExchange(ref _generations, new GenerationPair(new Generation(), current), generations);
        }
    }

    /// <summary>
    /// Bir kuşak: desen sözlüğünün başvurusu değişmez, sayaçlar <see cref="Interlocked"/> ile artar. Sayaçlar yalnız
    /// sözlüğe başarılı eklemeden sonra artar; sükûnette <see cref="CostBytes"/> sözlükteki desenlerin
    /// <see cref="EntryCost"/> toplamı, <see cref="Count"/> sözlüğün girdi sayısıdır.
    /// </summary>
    internal sealed class Generation
    {
        /// <summary>Kuşağın desenleri (ordinal). Değer kullanılmaz.</summary>
        internal readonly ConcurrentDictionary<string, byte> Patterns = new(StringComparer.Ordinal);

        private long _costBytes;
        private int _count;

        internal long CostBytes => Interlocked.Read(ref _costBytes);

        internal int Count => Volatile.Read(ref _count);

        internal void TryAdd(string pattern, long cost)
        {
            if (Patterns.TryAdd(pattern, 0))
            {
                Interlocked.Add(ref _costBytes, cost);
                Interlocked.Increment(ref _count);
            }
        }
    }

    /// <summary>Değişmez kuşak çifti; takas yeni bir çift kurar.</summary>
    internal sealed class GenerationPair(Generation current, Generation previous)
    {
        internal Generation Current { get; } = current;

        internal Generation Previous { get; } = previous;
    }
}
