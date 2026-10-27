using System.Text;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Security;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Security;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Configuration;

/// <summary>
/// Değişken belgelerini yazar ve okur (docs/yonetim-api.md "Değişkenler"; MR-4, MR-15). Secret değer zarf şifreli
/// saklanır; associated data değerin koordinatıdır (<c>variable/&lt;ortam&gt;/&lt;ad&gt;#value</c>), bu yüzden başka bir
/// ada ya da ortama taşınan zarf çözülmez. Değerler yalnız <see cref="ResolveForEnvironmentAsync"/>'te çözülür.
/// </summary>
internal sealed class VariableStore(SecretProtector protector, ILogger<VariableStore> logger)
{
    /// <summary>Secret değerin associated data'sı; global ortam boş dizedir (ör. <c>variable//API_KEY#value</c>).</summary>
    internal static string AssociatedData(string environment, string name) =>
        SecretProtector.Coordinate(DocumentKinds.Variable, environment, name, VariableDocument.ValueField);

    /// <summary>Değişkenin belge yazımı; secret ise değer şifrelenir.</summary>
    public DocumentWrite CreateWrite(string environment, string name, string value, bool secret)
    {
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentException.ThrowIfNullOrEmpty(name);
        ArgumentNullException.ThrowIfNull(value);
        var document = new VariableDocument
        {
            Secret = secret,
            Value = secret ? protector.Protect(value, AssociatedData(environment, name)) : value,
        };
        return new DocumentWrite(DocumentKinds.Variable, environment, name, DocumentKinds.CurrentVersion, document.ToJson());
    }

    /// <summary>Belgeyi katı okur; değer çözülmez. Sürüm farklıysa ya da JSON bozuksa fırlatır (fail-closed).</summary>
    public VariableDocument Read(StoredDocument stored)
    {
        ArgumentNullException.ThrowIfNull(stored);
        return VariableDocument.Read(stored, logger);
    }

    /// <summary>
    /// Ortamın birleşik ve çözülmüş değişken haritası (ordinal): global ∪ ortama özel, aynı adda ortama özel olan
    /// kazanır. Yalnız <paramref name="names"/>'teki adlar okunur ve çözülür; tanımsız adlar sonuçta yoktur. Birleşik
    /// haritanın boyutu dağıtım doğrulamasında denetlenir.
    /// </summary>
    /// <exception cref="EnvelopeDecryptionException">İstenen bir secret değerin zarfı çözülemedi (fail-closed).</exception>
    public async Task<IReadOnlyDictionary<string, string>> ResolveForEnvironmentAsync(
        IConfigTransaction tx, string environment, IReadOnlySet<string> names, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(tx);
        ArgumentException.ThrowIfNullOrEmpty(environment);
        ArgumentNullException.ThrowIfNull(names);

        var resolved = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var name in names)
        {
            // Ad kuralına uymayan ad hiçbir değişkenin kimliği değildir; boş kimlik depoda argüman hatası olurdu.
            if (!ConfigNames.IsVariableName(name))
            {
                continue;
            }

            var stored = await tx.GetDocumentAsync(DocumentKinds.Variable, environment, name, ct)
                ?? await tx.GetDocumentAsync(DocumentKinds.Variable, "", name, ct);
            if (stored is not null)
            {
                resolved.Add(name, Reveal(stored));
            }
        }

        return resolved;
    }

    /// <summary>
    /// Ortamın etkin kapsamındaki değişkenler, değer çözülmeden: <paramref name="names"/>'teki her tanımlı ad için
    /// ortama özel belge, yoksa global belge (ordinal). Secret değişkende <see cref="EffectiveVariable.PlainValue"/>
    /// null'dır; zarf hiç çözülmez. Tanımsız ve ad kuralına uymayan adlar sonuçta yoktur.
    /// </summary>
    /// <exception cref="InvalidOperationException">Bir belge okunamıyor (fail-closed).</exception>
    public async Task<IReadOnlyDictionary<string, EffectiveVariable>> ReadEffectiveAsync(
        IConfigTransaction tx, string environment, IEnumerable<string> names, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(tx);
        ArgumentException.ThrowIfNullOrEmpty(environment);
        ArgumentNullException.ThrowIfNull(names);

        var effective = new Dictionary<string, EffectiveVariable>(StringComparer.Ordinal);
        foreach (var name in names)
        {
            if (!ConfigNames.IsVariableName(name) || effective.ContainsKey(name))
            {
                continue;
            }

            var stored = await tx.GetDocumentAsync(DocumentKinds.Variable, environment, name, ct)
                ?? await tx.GetDocumentAsync(DocumentKinds.Variable, "", name, ct);
            if (stored is not null)
            {
                var document = Read(stored);
                effective.Add(name, new EffectiveVariable(document.Secret, document.Secret ? null : document.Value));
            }
        }

        return effective;
    }

    private string Reveal(StoredDocument stored)
    {
        var document = Read(stored);
        return document.Secret
            ? protector.Unprotect(document.Value, AssociatedData(stored.Environment, stored.Id))
            : document.Value;
    }
}

/// <summary>
/// Ortamın etkin kapsamındaki bir değişkenin bugünkü durumu: secret bayrağı ve yalnız düz değişkende değer.
/// <see cref="object.ToString"/> değeri yazmaz.
/// </summary>
internal sealed record EffectiveVariable(bool Secret, string? PlainValue)
{
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Secret = ").Append(Secret ? "true" : "false");
        return true;
    }
}
