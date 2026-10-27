using System.Buffers;
using System.Text.Json;

namespace AiConvertor.Core.Sync;

/// <summary>Olay akışına NDJSON satırı yazar.</summary>
public static class NdjsonWriter
{
    /// <summary>
    /// Olayı tek satır JSON ve <c>\n</c> olarak tek yazımla yazar, sonra akışı flush eder.
    /// </summary>
    /// <exception cref="ArgumentException">Satır <see cref="SyncProtocol.MaxEventLineBytes"/>'ı aşıyor.</exception>
    public static async ValueTask WriteAsync(Stream stream, SyncEvent value, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(value);

        var buffer = new ArrayBufferWriter<byte>(64);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            JsonSerializer.Serialize(writer, value, SyncJsonContext.Default.SyncEvent);
        }

        // Okuyucunun reddedeceği satır hiç yazılmaz.
        if (buffer.WrittenCount > SyncProtocol.MaxEventLineBytes)
        {
            throw new ArgumentException("The event exceeds the maximum NDJSON line length.", nameof(value));
        }

        buffer.Write("\n"u8);
        await stream.WriteAsync(buffer.WrittenMemory, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }
}
