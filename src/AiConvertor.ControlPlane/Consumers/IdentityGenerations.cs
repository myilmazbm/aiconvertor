using AiConvertor.ControlPlane.Documents;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging.Abstractions;

namespace AiConvertor.ControlPlane.Consumers;

/// <summary>
/// Ortamın kimlik nesli (docs/kimlik.md "Kimlik nesli", K-028 (a)). Kimlik malzemesini değiştiren her başarılı işlem
/// aynı yazma işleminde nesli tam 1 artırır; geri alınan işlemle artış da geri alınır. Ortam oluşturma nesli 1 artırır;
/// her ortamın nesli ≥ 1'dir. Belge yoksa nesil 0'dır; bu yalnız bu değişiklikten önce oluşturulmuş ortamlarda olur. Ortam
/// silme belgeyi korur; belge varsa (nesil &gt; 0) nesli 1 artırır, yoksa belge yazmaz. Yeniden oluşturulan ortam kaldığı
/// yerden sayar (K-021 emsali).
/// </summary>
internal static class IdentityGenerations
{
    /// <summary>
    /// Ortamın güncel nesli; <c>identity_meta</c> belgesi yoksa 0. Belge okunamıyorsa ya da sürümü desteklenmiyorsa
    /// fırlatır (fail-closed, istekte 500).
    /// </summary>
    public static async Task<long> ReadAsync(IConfigTransaction transaction, string environment, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(transaction);
        ArgumentException.ThrowIfNullOrEmpty(environment);
        var stored = await transaction.GetDocumentAsync(DocumentKinds.IdentityMeta, environment,
            DocumentKinds.IdentityMetaId, ct);
        return stored is null ? 0 : Read(stored);
    }

    /// <summary>
    /// Nesli 1 artırır ve yeni değeri döndürür: belge yoksa 1 ile eklenir, varsa sürümüyle güncellenir. Yalnız yazma
    /// işleminde çağrılır.
    /// </summary>
    public static async Task<long> BumpAsync(IConfigTransaction transaction, string environment, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(transaction);
        ArgumentException.ThrowIfNullOrEmpty(environment);
        var stored = await transaction.GetDocumentAsync(DocumentKinds.IdentityMeta, environment,
            DocumentKinds.IdentityMetaId, ct);
        var next = stored is null ? 1 : checked(Read(stored) + 1);

        // Tek yazıcı kuralıyla okunan belge commit'e dek değişmez; iki yazım da yalnız tutarsız depoda başarısız olur.
        var written = stored is null
            ? await transaction.TryInsertDocumentAsync(Write(environment, next), ct)
            : await transaction.TryUpdateDocumentAsync(Write(environment, next), stored.Version, ct) is not null;
        return written ? next : throw new InvalidOperationException("The identity generation could not be advanced.");
    }

    // Sınıf statiktir ve günlükçüsü yoktur: sürüm uyuşmazlığı yine fail-closed'dur; istek hattı 500'ü loglar.
    private static long Read(StoredDocument stored) => IdentityMetaDocument.Read(stored, NullLogger.Instance).Generation;

    private static DocumentWrite Write(string environment, long generation) => new(DocumentKinds.IdentityMeta, environment,
        DocumentKinds.IdentityMetaId, DocumentKinds.CurrentVersion,
        new IdentityMetaDocument { Generation = generation }.ToJson());
}
