using System.Buffers;
using System.Globalization;
using System.Text;

namespace AiConvertor.Core.Metrics;

/// <summary>Bir örnek satırı: etiket bloğu (<see cref="PrometheusTextWriter.Labels"/>) ve değer.</summary>
/// <param name="Labels">Yazılmaya hazır etiket bloğu; etiket yoksa boş dize.</param>
/// <param name="Value">Tam sayı değer ya da <paramref name="IsDouble"/> ise double'ın bitleri.</param>
/// <param name="IsDouble">Değer kayan noktalıdır.</param>
internal readonly record struct PrometheusSample(string Labels, long Value, bool IsDouble);

/// <summary>
/// Prometheus metin biçimi 0.0.4 yazıcısı (K-009: paketsiz). Metrik adında <c>[a-zA-Z0-9_:]</c>, etiket adında
/// <c>[a-zA-Z0-9_]</c> dışındaki her karakter (nokta dahil) <c>_</c> olur; rakamla başlayan ada <c>_</c> eklenir. Birim
/// ada eklenmez. Etiket değerinde ters bölü, çift tırnak ve satır sonu; açıklamada ters bölü ve satır sonu kaçışlanır.
/// Sayılar kültürden bağımsızdır.
/// </summary>
internal static class PrometheusTextWriter
{
    internal const string CounterSuffix = "_total";

    /// <summary>Dışa aktarılan ad: temizlenmiş ad; sayaçta <c>_total</c> soneki (ad zaten onunla bitmiyorsa).</summary>
    public static string MetricName(string name, bool counter)
    {
        var sanitized = Sanitize(name, allowColon: true);
        return counter && !sanitized.EndsWith(CounterSuffix, StringComparison.Ordinal)
            ? sanitized + CounterSuffix
            : sanitized;
    }

    /// <summary>Temizlenmiş etiket adı. İki nokta üst üste etiket adında geçersizdir (metin biçimi 0.0.4).</summary>
    public static string LabelName(string name) => Sanitize(name, allowColon: false);

    /// <summary>
    /// Etiket bloğu (<c>{a="x",b="y"}</c>; etiket yoksa boş dize). Etiketler temizlenmiş ada göre ordinal sıralanır;
    /// çağrı yerindeki sıra önemsizdir. Adı null olan ya da temizlenince iki etiketin adı aynı olan seri geçersizdir ve
    /// null döner; istisna fırlatılmaz.
    /// </summary>
    public static string? Labels(ReadOnlySpan<KeyValuePair<string, object?>> tags)
    {
        if (tags.IsEmpty)
        {
            return string.Empty;
        }

        var labels = new (string Name, string Value)[tags.Length];
        for (var i = 0; i < labels.Length; i++)
        {
            // Ölçüm API'si adı null olan etiketi engellemez.
            if (tags[i].Key is not { } key)
            {
                return null;
            }

            labels[i] = (LabelName(key), FormatValue(tags[i].Value));
        }

        Array.Sort(labels, static (x, y) => string.CompareOrdinal(x.Name, y.Name));
        var builder = new StringBuilder("{");
        for (var i = 0; i < labels.Length; i++)
        {
            if (i > 0)
            {
                if (string.Equals(labels[i].Name, labels[i - 1].Name, StringComparison.Ordinal))
                {
                    return null;
                }

                builder.Append(',');
            }

            builder.Append(labels[i].Name).Append("=\"");
            Escape(builder, labels[i].Value, quote: true);
            builder.Append('"');
        }

        return builder.Append('}').ToString();
    }

    /// <summary><c># HELP</c> (açıklama boş değilse) ve <c># TYPE</c> satırları.</summary>
    public static void WriteHeader(IBufferWriter<byte> output, string name, string? help, bool counter)
    {
        if (!string.IsNullOrEmpty(help))
        {
            var builder = new StringBuilder("# HELP ").Append(name).Append(' ');
            Escape(builder, help, quote: false);
            Write(output, builder.Append('\n').ToString());
        }

        Write(output, "# TYPE " + name + (counter ? " counter\n" : " gauge\n"));
    }

    /// <summary>Örnek satırı: ad, etiket bloğu, boşluk, değer ve satır sonu.</summary>
    public static void WriteSample(IBufferWriter<byte> output, string name, PrometheusSample sample)
    {
        Write(output, name);
        Write(output, sample.Labels);
        var span = output.GetSpan(32);
        span[0] = (byte)' ';
        var length = sample.IsDouble
            ? FormatDouble(BitConverter.Int64BitsToDouble(sample.Value), span[1..])
            : sample.Value.TryFormat(span[1..], out var written, default, CultureInfo.InvariantCulture)
                ? written
                : throw new InvalidOperationException("The value does not fit the buffer.");
        span[length + 1] = (byte)'\n';
        output.Advance(length + 2);
    }

    /// <summary>Etiket değerinin metni: dize olduğu gibi, bool küçük harfle, diğerleri değişmez kültürle.</summary>
    internal static string FormatValue(object? value) => value switch
    {
        null => string.Empty,
        string text => text,
        bool flag => flag ? "true" : "false",
        IFormattable formattable => formattable.ToString(null, CultureInfo.InvariantCulture),
        _ => value.ToString() ?? string.Empty,
    };

    private static int FormatDouble(double value, Span<byte> destination)
    {
        // Biçimin özel değerleri .NET'in değişmez kültür metinlerinden farklıdır ("Infinity").
        ReadOnlySpan<byte> special = double.IsNaN(value) ? "NaN"u8
            : double.IsPositiveInfinity(value) ? "+Inf"u8
            : double.IsNegativeInfinity(value) ? "-Inf"u8
            : default;
        if (!special.IsEmpty)
        {
            special.CopyTo(destination);
            return special.Length;
        }

        return value.TryFormat(destination, out var written, "R", CultureInfo.InvariantCulture)
            ? written
            : throw new InvalidOperationException("The value does not fit the buffer.");
    }

    private static string Sanitize(string name, bool allowColon)
    {
        var builder = new StringBuilder(name.Length + 1);
        if (name.Length == 0 || char.IsAsciiDigit(name[0]))
        {
            builder.Append('_');
        }

        foreach (var c in name)
        {
            builder.Append(char.IsAsciiLetterOrDigit(c) || c == '_' || (allowColon && c == ':') ? c : '_');
        }

        return builder.ToString();
    }

    private static void Escape(StringBuilder builder, string value, bool quote)
    {
        foreach (var c in value)
        {
            _ = c switch
            {
                '\\' => builder.Append(@"\\"),
                '\n' => builder.Append(@"\n"),
                '"' when quote => builder.Append("\\\""),
                _ => builder.Append(c),
            };
        }
    }

    private static void Write(IBufferWriter<byte> output, string text) => Encoding.UTF8.GetBytes(text, output);
}
