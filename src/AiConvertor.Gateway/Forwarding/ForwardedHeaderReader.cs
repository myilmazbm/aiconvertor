using System.Buffers;
using AiConvertor.Core.Http;
using Microsoft.Extensions.Primitives;

namespace AiConvertor.Gateway.Forwarding;

/// <summary><see cref="ForwardedHeaderReader.ReadPrevious"/> sonucu.</summary>
internal enum ForwardedReadStatus
{
    Element = 0,
    End = 1,
    Malformed = 2,
}

/// <summary>
/// RFC 7239 öğesinin gateway'in okuduğu parametreleri. Değerler tırnaksızdır ya da tırnakları atılmıştır; parametre
/// yoksa boştur. Hepsi başlık satırının dilimleridir.
/// </summary>
internal readonly ref struct ForwardedElement(
    ReadOnlySpan<char> @for, ReadOnlySpan<char> proto, ReadOnlySpan<char> host)
{
    public ReadOnlySpan<char> For { get; } = @for;

    public ReadOnlySpan<char> Proto { get; } = proto;

    public ReadOnlySpan<char> Host { get; } = host;
}

/// <summary>
/// <c>Forwarded</c> başlığını sağdan sola ve ayırmasız okur (RFC 7239, FR-4.7). Satırlar birleştirilmez: son satırdan
/// ilk satıra ilerlenir ve her satır kendi içinde sağdan okunur. Öğe sınırı sağdan bulunduğu için istemcinin yazdığı
/// bozuk ya da kapanmamış tırnaklı öğe, güvenilir proxy'nin sağa eklediği öğeyi yutamaz; yalnız kendisini ve solundakileri
/// etkiler.
/// </summary>
internal ref struct ForwardedHeaderReader
{
    private const int MaxElements = 32;

    // Tırnaksız değer: 0x21–0x7E, ',' ';' '"' '=' hariç. '[', ']' ve ':' tırnaksız IPv6 ve port için dahildir.
    private static readonly SearchValues<char> ValueChars = SearchValues.Create(
        "!#$%&'()*+-./0123456789:<>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~");

    private readonly StringValues _values;
    private ReadOnlySpan<char> _rest;
    private int _line;
    private int _count;
    private bool _inLine;
    private bool _done;

    public ForwardedHeaderReader(StringValues values)
    {
        _values = values;
        _line = values.Count;
    }

    /// <summary>
    /// Sağdan bir sonraki iyi biçimli öğeyi okur. Yalnız OWS'den oluşan liste öğeleri atlanır. Tüm satırlarda en çok 32
    /// öğe döner; sonra ya da <see cref="ForwardedReadStatus.Malformed"/>'dan sonra okuma sürmez (End döner).
    /// </summary>
    public ForwardedReadStatus ReadPrevious(out ForwardedElement element)
    {
        element = default;
        while (!_done && _count < MaxElements)
        {
            if (!_inLine)
            {
                if (_line == 0)
                {
                    break;
                }

                _rest = _values[--_line];
                _inLine = true;
            }

            var separator = LastSeparator(_rest, out var unclosed);
            var item = _rest[(separator + 1)..].Trim(" \t");
            _rest = separator < 0 ? default : _rest[..separator];
            _inLine = separator >= 0;
            if (unclosed || (!item.IsEmpty && !TryParseElement(item, out element)))
            {
                _done = true;
                return ForwardedReadStatus.Malformed;
            }

            if (!item.IsEmpty)
            {
                _count++;
                return ForwardedReadStatus.Element;
            }
        }

        _done = true;
        return ForwardedReadStatus.End;
    }

    /// <summary>
    /// Tırnak dışındaki son ','nin indeksini ya da -1 döner. Tırnak durumu sağdan izlenir; önünde tek sayıda '\'
    /// bulunan '"' kaçışlıdır. Tırnak kapanmadan satır başına varılırsa <paramref name="unclosed"/> true olur.
    /// </summary>
    private static int LastSeparator(ReadOnlySpan<char> line, out bool unclosed)
    {
        var quoted = false;
        while (true)
        {
            var i = quoted ? line.LastIndexOf('"') : line.LastIndexOfAny(',', '"');
            if (i < 0 || line[i] == ',')
            {
                unclosed = i < 0 && quoted;
                return i;
            }

            var before = line[..i];
            if ((before.Length - before.TrimEnd('\\').Length) % 2 == 0)
            {
                quoted = !quoted;
            }

            line = before;
        }
    }

    /// <summary>
    /// <c>ad=değer</c> parametrelerini soldan ayrıştırır. Parametre adı token'dır; <c>=</c> çevresinde boşluk yoktur,
    /// <c>;</c> çevresinde OWS kabul edilir. Boş parametre, <c>=</c>'siz ya da yinelenen RFC 7239 parametresi ve
    /// tırnaklı değerde <c>\</c> öğeyi bozar.
    /// </summary>
    private static bool TryParseElement(ReadOnlySpan<char> item, out ForwardedElement element)
    {
        element = default;
        ReadOnlySpan<char> forValue = default, proto = default, host = default;
        var seen = 0;
        while (true)
        {
            var equals = item.IndexOf('=');
            if (equals <= 0 || !HttpGrammar.IsToken(item[..equals]))
            {
                return false;
            }

            var name = item[..equals];
            item = item[(equals + 1)..];
            ReadOnlySpan<char> value;
            if (item.StartsWith('"'))
            {
                // Meşru for, proto ve host değerleri ters bölü içermez; kaçış açma yerine öğe bozuk sayılır.
                var close = item[1..].IndexOfAny('"', '\\') + 1;
                if (close == 0 || item[close] != '"')
                {
                    return false;
                }

                value = item[1..close];
                item = item[(close + 1)..];
            }
            else
            {
                var end = item.IndexOfAnyExcept(ValueChars);
                value = end < 0 ? item : item[..end];
                item = item[value.Length..];
                if (value.IsEmpty)
                {
                    return false;
                }
            }

            // Bayraklar: for 1, by 2, proto 4, host 8. Uzantı parametreleri yok sayılır.
            var flag = name.Equals("for", StringComparison.OrdinalIgnoreCase) ? 1
                : name.Equals("by", StringComparison.OrdinalIgnoreCase) ? 2
                : name.Equals("proto", StringComparison.OrdinalIgnoreCase) ? 4
                : name.Equals("host", StringComparison.OrdinalIgnoreCase) ? 8
                : 0;
            if ((seen & flag) != 0)
            {
                return false;
            }

            seen |= flag;
            switch (flag)
            {
                case 1:
                    forValue = value;
                    break;
                case 4:
                    proto = value;
                    break;
                case 8:
                    host = value;
                    break;
            }

            item = item.TrimStart(" \t");
            if (item.IsEmpty)
            {
                element = new ForwardedElement(forValue, proto, host);
                return true;
            }

            if (item[0] != ';')
            {
                return false;
            }

            item = item[1..].TrimStart(" \t");
        }
    }
}
