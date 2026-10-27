namespace AiConvertor.Core.Sync;

/// <summary>
/// Akıştan satır başına sınırlı NDJSON okuyucu. Ayırıcı <c>\n</c>'dir; sondaki <c>\r</c> kırpılır, boş satır atlanır.
/// Sınırı aşan satır ve akış sonundaki yarım satır <see cref="InvalidDataException"/> fırlatır; mesaj satır içeriğini
/// taşımaz. İstisnadan sonra okuyucu kullanılmaz. İş parçacığı güvenli değildir.
/// </summary>
public sealed class NdjsonReader
{
    private const int ChunkBytes = 4096;
    private const string LineTooLongMessage = "The NDJSON line exceeds the maximum length.";

    private readonly Stream _stream;
    private readonly int _maxLineBytes;

    // Tampon en çok maxLineBytes + 4 KiB'tır: en uzun geçerli satır, "\r\n" ve bir okuma parçası sığar.
    private readonly byte[] _buffer;
    private int _start;
    private int _scanned;
    private int _end;
    private bool _completed;

    /// <param name="stream">Okunacak akış; okuyucu onu kapatmaz.</param>
    /// <param name="maxLineBytes">Ayırıcı hariç en büyük satır boyutu (bayt).</param>
    public NdjsonReader(Stream stream, int maxLineBytes = SyncProtocol.MaxEventLineBytes)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxLineBytes);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(maxLineBytes, Array.MaxLength - ChunkBytes);
        _stream = stream;
        _maxLineBytes = maxLineBytes;
        _buffer = new byte[maxLineBytes + ChunkBytes];
    }

    /// <summary>
    /// Sonraki boş olmayan satırı ayırıcısız döndürür; akış sonunda null döner. Dönen bellek çağıranındır; sonraki
    /// okumalar onu değiştirmez.
    /// </summary>
    public async ValueTask<ReadOnlyMemory<byte>?> ReadLineAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            var newline = _buffer.AsSpan(_scanned, _end - _scanned).IndexOf((byte)'\n');
            if (newline >= 0)
            {
                var lineStart = _start;
                var lineEnd = _scanned + newline;
                _start = _scanned = lineEnd + 1;
                if (lineEnd > lineStart && _buffer[lineEnd - 1] == (byte)'\r')
                {
                    lineEnd--;
                }

                if (lineEnd - lineStart > _maxLineBytes)
                {
                    throw new InvalidDataException(LineTooLongMessage);
                }

                if (lineEnd > lineStart)
                {
                    return _buffer.AsSpan(lineStart, lineEnd - lineStart).ToArray();
                }

                continue;
            }

            _scanned = _end;

            // Ayırıcısız birikim satır + '\r' sınırını aştıysa hiçbir devam satırı geçerli kılamaz.
            if (_end - _start > _maxLineBytes + 1)
            {
                throw new InvalidDataException(LineTooLongMessage);
            }

            if (_completed)
            {
                if (_end > _start)
                {
                    throw new InvalidDataException("The NDJSON stream ended with an incomplete line.");
                }

                return null;
            }

            if (_end == _buffer.Length)
            {
                _buffer.AsSpan(_start, _end - _start).CopyTo(_buffer);
                _end -= _start;
                _scanned = _end;
                _start = 0;
            }

            var read = await _stream.ReadAsync(_buffer.AsMemory(_end), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                _completed = true;
            }

            _end += read;
        }
    }
}
