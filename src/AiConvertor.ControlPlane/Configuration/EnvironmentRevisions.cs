using AiConvertor.ControlPlane.Documents;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Configuration;

/// <summary>
/// Ortam enkarnasyonu kuralı (K-021): revizyon sayacı ortam silinse de korunur; ortamın bu enkarnasyonu yalnız
/// <c>environment_meta.first_revision</c> ve sonrasındaki revizyonları görür. Revizyon listesi, rollback ve dağıtım
/// tabanı bu kuralı buradan alır.
/// </summary>
internal sealed class EnvironmentRevisions(ILogger<EnvironmentRevisions> logger)
{
    /// <summary>Ortamın bu enkarnasyonundaki ilk revizyon numarası; ortam (enkarnasyon kaydı) yoksa null.</summary>
    public async Task<long?> GetFirstRevisionAsync(IConfigTransaction tx, string environment, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(tx);
        ArgumentException.ThrowIfNullOrEmpty(environment);
        var stored = await tx.GetDocumentAsync(DocumentKinds.EnvironmentMeta, "", environment, ct);
        return stored is null ? null : EnvironmentMetaDocument.Read(stored, logger).FirstRevision;
    }

    /// <summary>
    /// Etkin revizyon: sayaç <c>first_revision</c>'dan küçük değilse sayaç, değilse 0 (bu enkarnasyonda revizyon yok).
    /// Enkarnasyon kaydı yoksa da 0'dır; eski enkarnasyonun revizyonları hiçbir durumda görünmez.
    /// </summary>
    public async Task<long> GetActiveAsync(IConfigTransaction tx, string environment, CancellationToken ct)
    {
        var first = await GetFirstRevisionAsync(tx, environment, ct);
        return first is { } firstRevision ? Active(await tx.GetRevisionAsync(environment, ct), firstRevision) : 0;
    }

    /// <summary>Etkin revizyon kuralının kendisi.</summary>
    internal static long Active(long counter, long firstRevision) => counter >= firstRevision ? counter : 0;
}
