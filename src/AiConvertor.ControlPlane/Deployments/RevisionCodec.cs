using System.Globalization;
using System.IO.Compression;
using AiConvertor.ControlPlane.Security;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Security;

namespace AiConvertor.ControlPlane.Deployment;

/// <summary>
/// Revizyon içeriğinin kodlaması (docs/depolama.md "Revizyon içeriği"): <c>SnapshotSerializer.Serialize</c> → gzip →
/// zarf şifreleme. Associated data revizyonun koordinatıdır (<c>revision/&lt;ortam&gt;/&lt;rev&gt;#content</c>); başka
/// bir ortama ya da revizyona taşınan içerik çözülmez. İçerik çözülmemiş snapshot'tır: <c>${…}</c> başvuruları ve
/// <c>$${</c> kaçışları olduğu gibi durur, <c>variables</c> yalnız başvurulan değişkenleri taşır.
/// </summary>
internal sealed class RevisionCodec(SecretProtector protector)
{
    internal const string Kind = "revision";
    internal const string ContentField = "content";

    private const int CopyBufferSize = 81_920;

    /// <summary>İçeriğin associated data'sı (ör. <c>revision/test/3#content</c>).</summary>
    internal static string AssociatedData(string environment, long revision) =>
        SecretProtector.Coordinate(Kind, environment, revision.ToString(CultureInfo.InvariantCulture), ContentField);

    /// <summary>Serileştirilmiş snapshot'ı sıkıştırır ve şifreler; sonuç ikili zarftır.</summary>
    public byte[] Encode(string environment, long revision, ReadOnlySpan<byte> serialized)
    {
        ArgumentException.ThrowIfNullOrEmpty(environment);
        ArgumentOutOfRangeException.ThrowIfLessThan(revision, 1);
        using var compressed = new MemoryStream();
        using (var gzip = new GZipStream(compressed, CompressionLevel.Optimal, leaveOpen: true))
        {
            gzip.Write(serialized);
        }

        return protector.Protect(compressed.GetBuffer().AsSpan(0, (int)compressed.Length),
            AssociatedData(environment, revision));
    }

    /// <summary>
    /// Zarfı revizyonun associated data'sıyla çözer ve sıkıştırılmış snapshot'ı (gzip) döndürür; içeriği açmaz.
    /// <c>snapshot</c> ucu bu baytları olduğu gibi gönderir; açma ve doğrulama Agent'ındır.
    /// </summary>
    /// <exception cref="EnvelopeDecryptionException">Zarf çözülemedi ya da başka bir ortama veya revizyona ait.</exception>
    public byte[] DecryptCompressed(string environment, long revision, ReadOnlySpan<byte> content)
    {
        ArgumentException.ThrowIfNullOrEmpty(environment);
        return protector.Unprotect(content, AssociatedData(environment, revision));
    }

    /// <summary>
    /// İçeriği çözer ve snapshot'ı katı okur. Açılmış boyut <see cref="SnapshotSerializer.MaxSnapshotBytes"/> ile
    /// sınırlıdır; aşım, bozuk sıkıştırma, okunamayan snapshot ya da başka bir revizyona ait içerik istisnadır
    /// (fail-closed, istekte 500). Mesajlar içerik taşımaz.
    /// </summary>
    /// <exception cref="EnvelopeDecryptionException">Zarf çözülemedi.</exception>
    /// <exception cref="InvalidDataException">İçerik açılamadı ya da geçerli bir snapshot değil.</exception>
    public ConfigSnapshot Decode(string environment, long revision, ReadOnlySpan<byte> content)
    {
        var compressed = DecryptCompressed(environment, revision, content);
        using var output = new MemoryStream();
        using (var input = new MemoryStream(compressed, writable: false))
        using (var gzip = new GZipStream(input, CompressionMode.Decompress))
        {
            // Sıkıştırma bombası belleği tüketmesin diye sınır parça parça denetlenir.
            var buffer = new byte[CopyBufferSize];
            int read;
            while ((read = gzip.Read(buffer)) > 0)
            {
                if (output.Length + read > SnapshotSerializer.MaxSnapshotBytes)
                {
                    throw new InvalidDataException("The revision content exceeds the snapshot size limit.");
                }

                output.Write(buffer, 0, read);
            }
        }

        if (!SnapshotSerializer.TryDeserialize(output.GetBuffer().AsSpan(0, (int)output.Length), out var snapshot, out _))
        {
            throw new InvalidDataException("The revision content is not a valid snapshot.");
        }

        if (snapshot.Revision != revision || !string.Equals(snapshot.Environment.Name, environment, StringComparison.Ordinal))
        {
            throw new InvalidDataException("The revision content does not belong to the revision.");
        }

        return snapshot;
    }
}
