using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Runtime.CompilerServices;
using Tags = System.ReadOnlySpan<System.Collections.Generic.KeyValuePair<string, object?>>;

namespace AiConvertor.Core.Metrics;

/// <summary>
/// Bir uygulamanın <c>System.Diagnostics.Metrics</c> araçlarını Prometheus metin biçiminde (0.0.4) yazar (K-009,
/// K-036 (f)). Yalnız kurucuya verilen fabrikanın kurduğu (<see cref="Meter.Scope"/>) ve adı <c>AiConvertor.</c> ile
/// başlayan Meter'lar dinlenir: aynı süreçteki başka uygulamanın ve çerçevenin Meter'ları yazılmaz.
/// </summary>
/// <remarks>
/// Counter ve ObservableCounter <c>counter</c> (<c>_total</c> sonekli), UpDownCounter, Gauge ve gözlemlenebilir eşleri
/// <c>gauge</c> olarak yazılır; Histogram yazılmaz (FR-11.8, 1.0). Seri başına en çok <see cref="MaxTagsPerSeries"/>
/// etiket, araç başına en çok <see cref="MaxSeriesPerInstrument"/> seri tutulur. Sınırı aşan ya da biçimde geçersiz
/// (yinelenen ya da null etiket adı) her ölçüm yazılmaz ve <see cref="DroppedName"/> araç adıyla 1 artar; kazıma sürer.
/// Eşzamanlı araçlarda var olan serinin güncellemesi ayırma ve kilit içermez; gözlemlenebilir araçlar yalnız kazımada
/// okunur.
/// <para>
/// Seçim kararlıdır (T-M7-04 (2)): her araç yayımlandığında, her seri ilk ölçümünde monoton bir sıra numarası alır. Aynı
/// dışa aktarım adını veren araçlardan ve aynı etiket bloğunu veren serilerden yalnız ilk oluşturulan yazılır; ötekiler
/// düşer ve sayılır, değerler toplanmaz.
/// </para>
/// </remarks>
public sealed class PrometheusExporter : IDisposable
{
    /// <summary>Yanıtın içerik türü.</summary>
    public const string ContentType = "text/plain; version=0.0.4; charset=utf-8";

    internal const string MeterPrefix = "AiConvertor.";
    internal const int MaxTagsPerSeries = 8;
    internal const int MaxSeriesPerInstrument = 1_000;
    internal const string DroppedName = "aiconvertor_metrics_series_dropped_total";
    internal const string InstrumentLabel = "instrument";

    private const string DroppedHelp = "Measurements not exported because the series had more than 8 tags, the "
        + "instrument had 1000 series or the series was invalid in the text format, by instrument.";

    private readonly IMeterFactory _scope;
    private readonly MeterListener _listener;
    private readonly ConcurrentDictionary<Instrument, InstrumentState> _instruments = new();

    // Kazımalar sırayla yürür; bekleyen eşzamansız kazıma iş parçacığı tutmaz (7G-3). Bekleme tutamacı istenmediği için
    // semaforun bırakılması gerekmez.
    private readonly SemaphoreSlim _scrapeGate = new(1, 1);
    private long _instrumentSequence;
    private bool _disposed;

    /// <param name="scope">Dinlenecek Meter'ları kuran fabrika (uygulamanın DI'daki <see cref="IMeterFactory"/>'si).</param>
    public PrometheusExporter(IMeterFactory scope)
    {
        ArgumentNullException.ThrowIfNull(scope);
        _scope = scope;
        _listener = new MeterListener
        {
            InstrumentPublished = OnPublished,
            MeasurementsCompleted = (instrument, state) => _instruments.TryRemove(instrument, out _),
        };
        _listener.SetMeasurementEventCallback<byte>(static (_, value, tags, state) => Of(state).Record(value, tags));
        _listener.SetMeasurementEventCallback<short>(static (_, value, tags, state) => Of(state).Record(value, tags));
        _listener.SetMeasurementEventCallback<int>(static (_, value, tags, state) => Of(state).Record(value, tags));
        _listener.SetMeasurementEventCallback<long>(static (_, value, tags, state) => Of(state).Record(value, tags));
        _listener.SetMeasurementEventCallback<float>(static (_, value, tags, state) => Of(state).Record(value, tags));
        _listener.SetMeasurementEventCallback<double>(static (_, value, tags, state) => Of(state).Record(value, tags));
        _listener.SetMeasurementEventCallback<decimal>(
            static (_, value, tags, state) => Of(state).Record((double)value, tags));
        _listener.Start();
    }

    /// <summary>
    /// Bütün araçları yazar. Kazımalar tek bir semaforla sıralıdır ve sıra iş parçacığı tutmadan beklenir (7G-3);
    /// gözlemlenebilir araçların geri çağrıları burada çalışır. Aileler dışa aktarılan ada, seriler etiket bloğuna göre
    /// ordinal sıralanır. İptal yalnız sıra beklenirken geçerlidir; iptal edilmiş belirteç tampona yazmadan
    /// <see cref="OperationCanceledException"/> verir. Kazımanın kendisi kısa ve eşzamanlıdır; önbellek yoktur.
    /// </summary>
    public async Task WriteToAsync(IBufferWriter<byte> output, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(output);
        cancellationToken.ThrowIfCancellationRequested();
        await _scrapeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Scrape(output);
        }
        finally
        {
            _scrapeGate.Release();
        }
    }

    public void Dispose()
    {
        // Süren kazıma bitmeden dinleyici kapanmaz.
        _scrapeGate.Wait();
        try
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
        }
        finally
        {
            _scrapeGate.Release();
        }

        _listener.Dispose();
    }

    // Yalnız kazıma semaforu altında çağrılır.
    private void Scrape(IBufferWriter<byte> output)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var states = _instruments.Values.ToArray();
        foreach (var state in states.Where(state => state.Observable))
        {
            state.Reset();
        }

        try
        {
            _listener.RecordObservableInstruments();
        }
        catch (AggregateException)
        {
            // Atan geri çağrının aracı bu kazımada eksik kalır; öteki araçlar yine yazılır.
        }

        // Kararlı sıra: dışa aktarım adı, Meter adı, yayım sırası. Aynı dışa aktarım adını veren araçlardan ilk yayımlanan
        // (en küçük sıra numarası) yazılır; ötekilerin serileri düşer.
        Array.Sort(states, static (x, y) =>
        {
            var byName = string.CompareOrdinal(x.ExportName, y.ExportName);
            if (byName != 0)
            {
                return byName;
            }

            var byMeter = string.CompareOrdinal(x.MeterName, y.MeterName);
            return byMeter != 0 ? byMeter : x.Sequence.CompareTo(y.Sequence);
        });
        var families = new List<(string Name, string? Help, bool Counter, List<PrometheusSample> Samples)>();
        for (var start = 0; start < states.Length;)
        {
            var end = start + 1;
            var first = states[start];
            while (end < states.Length
                   && string.Equals(states[end].ExportName, first.ExportName, StringComparison.Ordinal))
            {
                if (states[end].Sequence < first.Sequence)
                {
                    first = states[end];
                }

                end++;
            }

            for (var i = start; i < end; i++)
            {
                if (!ReferenceEquals(states[i], first))
                {
                    states[i].Drop(states[i].SeriesCount);
                }
            }

            // Ürünün kendi ailesinin adını veren araç yazılmaz; serileri düşer.
            if (string.Equals(first.ExportName, DroppedName, StringComparison.Ordinal))
            {
                first.Drop(first.SeriesCount);
            }
            else
            {
                families.Add((first.ExportName, first.Help, first.Counter, first.Samples()));
            }

            start = end;
        }

        // Aynı adlı araçların (ör. aynı adlı iki Meter'da) düşen sayıları tek etiket bloğunda toplanır: blok yinelenemez.
        var dropped = new SortedDictionary<string, long>(StringComparer.Ordinal);
        foreach (var state in states)
        {
            if (state.Dropped > 0)
            {
                dropped[state.Name] = dropped.GetValueOrDefault(state.Name) + state.Dropped;
            }
        }

        if (dropped.Count > 0)
        {
            families.Add((DroppedName, DroppedHelp, true, [.. dropped.Select(pair => new PrometheusSample(
                PrometheusTextWriter.Labels([new(InstrumentLabel, pair.Key)])!, pair.Value, IsDouble: false))]));
        }

        foreach (var (name, help, counter, samples) in families.OrderBy(family => family.Name, StringComparer.Ordinal))
        {
            PrometheusTextWriter.WriteHeader(output, name, help, counter);
            foreach (var sample in samples)
            {
                PrometheusTextWriter.WriteSample(output, name, sample);
            }
        }
    }

    private static InstrumentState Of(object? state) => (InstrumentState)state!;

    private void OnPublished(Instrument instrument, MeterListener listener)
    {
        if (ReferenceEquals(instrument.Meter.Scope, _scope)
            && instrument.Meter.Name.StartsWith(MeterPrefix, StringComparison.Ordinal)
            && InstrumentState.Create(instrument, Interlocked.Increment(ref _instrumentSequence)) is { } state)
        {
            _instruments[instrument] = state;
            listener.EnableMeasurementEvents(instrument, state);
        }
    }

    /// <summary>Bir aracın serileri ve sayaçları.</summary>
    private sealed class InstrumentState
    {
        private readonly ConcurrentDictionary<SeriesKey, Series> _series = new(SeriesKeyComparer.Instance);
        private readonly ConcurrentDictionary<SeriesKey, Series>.AlternateLookup<Tags> _lookup;
        private readonly Lock _addLock = new();
        private readonly bool _lastValue;
        private readonly bool _floating;
        private int _count;
        private long _nextSeries;
        private long _dropped;

        private InstrumentState(
            Instrument instrument, long sequence, bool counter, bool observable, bool lastValue, bool floating)
        {
            _lookup = _series.GetAlternateLookup<Tags>();
            Name = instrument.Name;
            MeterName = instrument.Meter.Name;
            Sequence = sequence;
            Help = instrument.Description;
            Counter = counter;
            Observable = observable;
            ExportName = PrometheusTextWriter.MetricName(instrument.Name, counter);
            _lastValue = lastValue;
            _floating = floating;
        }

        public string Name { get; }

        public string MeterName { get; }

        /// <summary>Aracın yayım sırası; aynı dışa aktarım adını veren araçlardan en küçüğü yazılır.</summary>
        public long Sequence { get; }

        public string ExportName { get; }

        public string? Help { get; }

        public bool Counter { get; }

        public bool Observable { get; }

        public long Dropped => Volatile.Read(ref _dropped);

        public int SeriesCount => Volatile.Read(ref _count);

        /// <summary>Desteklenen araç için durum; Histogram ve bilinmeyen tipte null.</summary>
        public static InstrumentState? Create(Instrument instrument, long sequence)
        {
            var type = instrument.GetType();
            if (!type.IsGenericType)
            {
                return null;
            }

            var definition = type.GetGenericTypeDefinition();
            var argument = type.GetGenericArguments()[0];
            var floating = argument == typeof(float) || argument == typeof(double) || argument == typeof(decimal);

            // Sayaçlar toplanır; gözlemlenebilir araçların ölçümü kendisi toplamdır ya da anlık değerdir.
            return definition == typeof(Counter<>) ? new(instrument, sequence, true, false, false, floating)
                : definition == typeof(ObservableCounter<>) ? new(instrument, sequence, true, true, true, floating)
                : definition == typeof(UpDownCounter<>) ? new(instrument, sequence, false, false, false, floating)
                : definition == typeof(Gauge<>) ? new(instrument, sequence, false, false, true, floating)
                : definition == typeof(ObservableUpDownCounter<>) || definition == typeof(ObservableGauge<>)
                    ? new(instrument, sequence, false, true, true, floating)
                : null;
        }

        public void Record(long value, Tags tags)
        {
            if (Find(tags) is not { } series)
            {
                return;
            }

            if (_lastValue)
            {
                Interlocked.Exchange(ref series.Value, value);
            }
            else
            {
                Interlocked.Add(ref series.Value, value);
            }
        }

        public void Record(double value, Tags tags)
        {
            if (Find(tags) is not { } series)
            {
                return;
            }

            // Bitler üzerinden karşılaştırılır: NaN kendine eşit değildir ve döngü bitmezdi.
            long initial;
            long computed;
            do
            {
                initial = Volatile.Read(ref series.Value);
                var next = _lastValue ? value : BitConverter.Int64BitsToDouble(initial) + value;
                computed = BitConverter.DoubleToInt64Bits(next);
            }
            while (Interlocked.CompareExchange(ref series.Value, computed, initial) != initial);
        }

        public void Drop(long count) => Interlocked.Add(ref _dropped, count);

        /// <summary>Gözlemlenebilir aracın serilerini kazımadan önce boşaltır; yalnız kazıma kilidi altında.</summary>
        public void Reset()
        {
            lock (_addLock)
            {
                _series.Clear();
                _count = 0;
            }
        }

        /// <summary>
        /// Etiket bloğuna, sonra serinin sıra numarasına göre sıralı örnekler; geçersiz blok düşürülür. Farklı tipte eşit
        /// görünen değerler (ör. 1 ve 1L) aynı bloğu verir; yinelenen satır biçimi bozacağı için yalnız ilk oluşturulan
        /// seri yazılır, ötekiler düşer.
        /// </summary>
        public List<PrometheusSample> Samples()
        {
            var ordered = new List<(PrometheusSample Sample, long Sequence)>(SeriesCount);
            foreach (var (key, series) in _series)
            {
                if (PrometheusTextWriter.Labels(key.Pairs) is { } labels)
                {
                    ordered.Add((new PrometheusSample(labels, Volatile.Read(ref series.Value), _floating),
                        series.Sequence));
                }
                else
                {
                    Drop(1);
                }
            }

            ordered.Sort(static (x, y) =>
            {
                var byLabels = string.CompareOrdinal(x.Sample.Labels, y.Sample.Labels);
                return byLabels != 0 ? byLabels : x.Sequence.CompareTo(y.Sequence);
            });
            var samples = new List<PrometheusSample>(ordered.Count);
            foreach (var (sample, _) in ordered)
            {
                if (samples.Count > 0 && string.Equals(samples[^1].Labels, sample.Labels, StringComparison.Ordinal))
                {
                    Drop(1);
                }
                else
                {
                    samples.Add(sample);
                }
            }

            return samples;
        }

        private Series? Find(Tags tags)
        {
            if (tags.Length > MaxTagsPerSeries)
            {
                Drop(1);
                return null;
            }

            // Anahtar ada göre sıralı etiketlerdir; sıralı gelen (sık durum) kopyalanmaz, diğeri yığında sıralanır.
            TagBuffer buffer = default;
            scoped Tags key = tags;
            if (!IsOrdered(tags))
            {
                Span<KeyValuePair<string, object?>> sorted = buffer;
                sorted = sorted[..tags.Length];
                tags.CopyTo(sorted);
                Sort(sorted);
                if (!IsOrdered(sorted))
                {
                    // Yinelenen etiket adı metin biçiminde geçersizdir.
                    Drop(1);
                    return null;
                }

                key = sorted;
            }

            return _lookup.TryGetValue(key, out var series) ? series : Add(key);
        }

        private Series? Add(Tags key)
        {
            // Null etiket adı metin biçiminde yazılamaz: seri kurulmaz, yalnız bu ölçüm düşer ve kazıma sürer
            // (T-M7-04 (1)). Denetim yalnız yeni seri yolundadır; var olan serinin güncellemesi değişmez.
            if (HasNullName(key))
            {
                Drop(1);
                return null;
            }

            lock (_addLock)
            {
                if (_lookup.TryGetValue(key, out var series))
                {
                    return series;
                }

                if (_count == MaxSeriesPerInstrument)
                {
                    Drop(1);
                    return null;
                }

                series = new Series(_nextSeries++);
                _lookup.TryAdd(key, series);
                Volatile.Write(ref _count, _count + 1);
                return series;
            }
        }

        private static bool HasNullName(Tags tags)
        {
            foreach (var tag in tags)
            {
                if (tag.Key is null)
                {
                    return true;
                }
            }

            return false;
        }

        private static bool IsOrdered(Tags tags)
        {
            for (var i = 1; i < tags.Length; i++)
            {
                if (string.CompareOrdinal(tags[i - 1].Key, tags[i].Key) >= 0)
                {
                    return false;
                }
            }

            return true;
        }

        // En çok 8 öğe: ekleme sıralaması ayırma yapmaz.
        private static void Sort(Span<KeyValuePair<string, object?>> tags)
        {
            for (var i = 1; i < tags.Length; i++)
            {
                var current = tags[i];
                var j = i - 1;
                for (; j >= 0 && string.CompareOrdinal(tags[j].Key, current.Key) > 0; j--)
                {
                    tags[j + 1] = tags[j];
                }

                tags[j + 1] = current;
            }
        }
    }

    /// <param name="sequence">
    /// Aracın içindeki oluşturma sırası; aynı etiket bloğunu veren serilerden en küçüğü yazılır.
    /// </param>
    private sealed class Series(long sequence)
    {
        public long Value;

        public long Sequence { get; } = sequence;
    }

    /// <summary>Serinin anahtarı: ada göre sıralı etiketler ve önceden hesaplanmış özet.</summary>
    private readonly struct SeriesKey(KeyValuePair<string, object?>[] tags, int hash)
    {
        public KeyValuePair<string, object?>[] Pairs { get; } = tags;

        public int Hash { get; } = hash;
    }

    /// <summary>Anahtarın eşitliği; sıralı etiket aralığıyla ayırmasız arama da sağlar.</summary>
    private sealed class SeriesKeyComparer : IEqualityComparer<SeriesKey>, IAlternateEqualityComparer<Tags, SeriesKey>
    {
        public static readonly SeriesKeyComparer Instance = new();

        public bool Equals(SeriesKey x, SeriesKey y) => x.Hash == y.Hash && TagsEqual(x.Pairs, y.Pairs);

        public int GetHashCode(SeriesKey key) => key.Hash;

        public bool Equals(Tags alternate, SeriesKey other) => TagsEqual(alternate, other.Pairs);

        public int GetHashCode(Tags alternate)
        {
            var hash = new HashCode();
            foreach (var tag in alternate)
            {
                hash.Add(tag.Key, StringComparer.Ordinal);
                hash.Add(tag.Value);
            }

            return hash.ToHashCode();
        }

        public SeriesKey Create(Tags alternate) => new(alternate.ToArray(), GetHashCode(alternate));

        // Değerler kendi Equals'ıyla karşılaştırılır; dizede bu ordinaldir.
        private static bool TagsEqual(Tags alternate, KeyValuePair<string, object?>[] tags)
        {
            if (alternate.Length != tags.Length)
            {
                return false;
            }

            for (var i = 0; i < tags.Length; i++)
            {
                if (!string.Equals(alternate[i].Key, tags[i].Key, StringComparison.Ordinal)
                    || !object.Equals(alternate[i].Value, tags[i].Value))
                {
                    return false;
                }
            }

            return true;
        }
    }

    [InlineArray(MaxTagsPerSeries)]
    private struct TagBuffer
    {
        private KeyValuePair<string, object?> _element;
    }
}
