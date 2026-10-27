using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Sync;

namespace AiConvertor.Agent.State;

/// <summary>
/// <c>identity-set.bin</c>'in zarf içindeki ikili biçimi (docs/senkron-protokolu.md "Ajan: kimlik kümesi"): bayt 0
/// <c>format_version</c> (1); bayt 1–8 nesil (<c>Int64</c> big-endian, ≥ 1); bayt 9 ortam adının uzunluğu L (1–64);
/// sonraki L bayt ortam adı (ASCII <c>[a-z0-9-]</c>); kalan baytlar CP'den gelen gzip
/// (1..<see cref="SyncProtocol.MaxCompressedIdentitySetBytes"/>). Base64 ve ara dize yoktur: 16 MiB'lık küme diskte ve
/// bellekte bir kez durur.
/// </summary>
/// <param name="Environment">Kümenin ortamı.</param>
/// <param name="Generation">Kümenin nesli.</param>
/// <param name="Compressed">
/// CP'den gelen gzip baytları. Özel anahtar taşır; <c>ToString()</c> içeriği değil yalnız uzunluğu yazar
/// (<see cref="ReadOnlyMemory{T}.ToString"/>).
/// </param>
internal sealed record IdentitySetFile(string Environment, long Generation, ReadOnlyMemory<byte> Compressed)
{
    internal const byte FormatVersion = 1;

    // format_version + nesil + ortam adının uzunluğu.
    private const int HeaderBytes = 1 + sizeof(long) + 1;

    /// <summary>İç biçimi yazar.</summary>
    /// <exception cref="ArgumentException">Ortam adı, nesil ya da gzip uzunluğu biçimin kuralına uymuyor.</exception>
    internal static byte[] Encode(IdentitySetFile file)
    {
        ArgumentNullException.ThrowIfNull(file);
        if (!ConfigNames.IsIdentifier(file.Environment) || file.Generation < 1
            || file.Compressed.Length is < 1 or > (int)SyncProtocol.MaxCompressedIdentitySetBytes)
        {
            throw new ArgumentException("The identity set does not fit the identity set file format.", nameof(file));
        }

        var length = file.Environment.Length;
        var content = new byte[HeaderBytes + length + file.Compressed.Length];
        content[0] = FormatVersion;
        BinaryPrimitives.WriteInt64BigEndian(content.AsSpan(1), file.Generation);
        content[HeaderBytes - 1] = (byte)length;
        Encoding.ASCII.GetBytes(file.Environment, content.AsSpan(HeaderBytes));
        file.Compressed.Span.CopyTo(content.AsSpan(HeaderBytes + length));
        return content;
    }

    /// <summary>
    /// İç biçimi katı okur; gzip baytları kopyalanmaz, <paramref name="content"/>'in dilimidir. Biçime uymayan içerik
    /// (<c>format_version</c> ≠ 1 dahil) false döner.
    /// </summary>
    internal static bool TryDecode(ReadOnlyMemory<byte> content, [NotNullWhen(true)] out IdentitySetFile? file)
    {
        file = null;
        var span = content.Span;
        if (span.Length < HeaderBytes || span[0] != FormatVersion)
        {
            return false;
        }

        var generation = BinaryPrimitives.ReadInt64BigEndian(span[1..]);
        int length = span[HeaderBytes - 1];
        var compressed = span.Length - HeaderBytes - length;
        if (generation < 1 || length is < 1 or > ConfigNames.MaxIdentifierLength
            || compressed is < 1 or > (int)SyncProtocol.MaxCompressedIdentitySetBytes)
        {
            return false;
        }

        // ASCII dışı bayt '?' olur ve kimlik kuralına takılır.
        var environment = Encoding.ASCII.GetString(span.Slice(HeaderBytes, length));
        if (!ConfigNames.IsIdentifier(environment))
        {
            return false;
        }

        file = new IdentitySetFile(environment, generation, content[(HeaderBytes + length)..]);
        return true;
    }
}
