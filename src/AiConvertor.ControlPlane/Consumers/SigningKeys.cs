using System.Security.Cryptography;
using AiConvertor.Api.Contracts.Consumers;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.ControlPlane.Access;
using AiConvertor.ControlPlane.Audit;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Http;
using AiConvertor.ControlPlane.Security;
using AiConvertor.Core.Security;
using AiConvertor.Core.Sync;
using AiConvertor.Identity.Tokens;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Consumers;

/// <summary>
/// Ortamın ES256 imza anahtarları (docs/kimlik.md "İmza anahtarı yaşam döngüsü", docs/yonetim-api.md "İmza
/// anahtarları"; K-028 (d)). Etkin anahtar özel anahtarını zarf şifreli taşır; döndürmede önceki etkin anahtar özel
/// anahtarı silinerek pasif olur ve ortamda en çok <see cref="IdentitySetRules.MaxSigningKeys"/> anahtar kalır. Bütün
/// metotlar çağıranın işleminde çalışır; commit ve değişim sinyali çağıranındır.
/// </summary>
internal sealed class SigningKeys(SecretProtector protector, TimeProvider time, ILogger<SigningKeys> logger)
{
    internal const string CreateAction = "signing_key.create";
    internal const string RotateAction = "signing_key.rotate";

    /// <summary>Yeni <c>kid</c> ortamdaki bir anahtarla çakışırsa anahtar en çok bu kadar kez yeniden üretilir; sonra 500.</summary>
    internal const int MaxKidRetries = 3;

    /// <summary>Anahtar üreticisi; testler <c>kid</c> çakışmasını bununla kurar.</summary>
    internal Func<SigningKeyPair> Generator { get; init; } = SigningKeyMaterial.Generate;

    /// <summary>Özel anahtarın alan koordinatı: <c>signing_key/&lt;ortam&gt;/&lt;kid&gt;#private_key</c>.</summary>
    internal static string AssociatedData(string environment, string kid) =>
        SecretProtector.Coordinate(DocumentKinds.SigningKey, environment, kid, SigningKeyDocument.PrivateKeyField);

    /// <summary>PKCS#8 baytlarının base64 yazımını anahtarın koordinatıyla zarflar (<c>enc:v1:…</c>).</summary>
    internal static string ProtectPrivateKey(SecretProtector protector, string environment, string kid,
        ReadOnlySpan<byte> pkcs8)
    {
        ArgumentNullException.ThrowIfNull(protector);
        return protector.Protect(Convert.ToBase64String(pkcs8), AssociatedData(environment, kid));
    }

    /// <summary>
    /// Zarfı çözer ve PKCS#8'in base64 yazımını döndürür; değer kimlik kümesindeki <c>private_key</c> biçimidir.
    /// </summary>
    /// <exception cref="EnvelopeDecryptionException">Zarf çözülemedi (başka koordinat, bozuk zarf ya da başka master key).</exception>
    internal static string UnprotectPrivateKey(SecretProtector protector, string environment, string kid, string envelope)
    {
        ArgumentNullException.ThrowIfNull(protector);
        return protector.Unprotect(envelope, AssociatedData(environment, kid));
    }

    /// <summary>
    /// Ortamda etkin anahtar yoksa etkin bir anahtar ve <c>signing_key.create</c> audit satırı yazar ve true döndürür;
    /// varsa hiçbir şey yazmaz. Nesli artırmaz: çağıranın mutasyonu artırır. Ortamın varlığını çağıran denetler.
    /// </summary>
    public async Task<bool> EnsureActiveAsync(IConfigTransaction transaction, string environment, HttpContext context,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(transaction);
        ArgumentNullException.ThrowIfNull(context);
        if ((await ReadAllAsync(transaction, environment, ct)).Any(k => k.Document.Active))
        {
            return false;
        }

        var (kid, _) = await InsertActiveAsync(transaction, environment, Actor(context), ct);
        await AuditLog.AppendAsync(transaction, context, CreateAction, Target(environment, kid),
            new Dictionary<string, object?> { ["kid"] = kid }, ct);
        return true;
    }

    /// <summary>
    /// Anahtarı döndürür: ortam yoksa 404 ERR-603. Yeni etkin anahtar yazılır; önceki etkin anahtar özel anahtarsız
    /// yeniden yazılarak pasif olur; diğer anahtarlar silinir. Nesil 1 artar ve <c>signing_key.rotate</c> yazılır:
    /// details <c>{"kid":…,"retired":[…]}</c>, <c>retired</c> silinen <c>kid</c>'ler (ordinal sıralı).
    /// </summary>
    public async Task<SigningKeyResource> RotateAsync(IConfigTransaction transaction, string environment,
        HttpContext context, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(transaction);
        ArgumentNullException.ThrowIfNull(context);
        await EnsureEnvironmentAsync(transaction, environment, ct);
        var existing = Sorted(await ReadAllAsync(transaction, environment, ct));
        var (kid, created) = await InsertActiveAsync(transaction, environment, Actor(context), ct);

        // Ortamda etkin anahtar ve bir önceki kalır (MaxSigningKeys = 2): en yeni etkin anahtar pasif olur; diğerleri
        // (daha eski pasifler, tutarsız depoda fazladan etkinler) silinir.
        var previous = existing.FindIndex(k => k.Document.Active);
        var retired = new List<string>(existing.Count);
        for (var i = 0; i < existing.Count; i++)
        {
            var key = existing[i];
            bool done;
            if (i == previous)
            {
                var passive = key.Document with { Active = false, PrivateKey = null };
                done = await transaction.TryUpdateDocumentAsync(Write(environment, key.Kid, passive), key.Stored.Version, ct)
                    is not null;
            }
            else
            {
                done = await transaction.TryDeleteDocumentAsync(DocumentKinds.SigningKey, environment, key.Kid,
                    key.Stored.Version, ct);
                retired.Add(key.Kid);
            }

            if (!done)
            {
                // Okunan belge tek yazıcı kuralıyla commit'e dek değişmez; başarısızlık tutarsız depodur.
                throw new InvalidOperationException("A signing key document changed during rotation.");
            }
        }

        retired.Sort(StringComparer.Ordinal);
        await IdentityGenerations.BumpAsync(transaction, environment, ct);
        await AuditLog.AppendAsync(transaction, context, RotateAction, Target(environment, kid),
            new Dictionary<string, object?> { ["kid"] = kid, ["retired"] = retired }, ct);
        return Resource(environment, kid, created);
    }

    /// <summary>
    /// Ortamın anahtarları: <c>created_at</c> azalan, eşitlikte <c>kid</c> ordinal sıralı; özel ya da genel anahtar
    /// içermez ve zarf çözülmez. Ortam yoksa 404 ERR-603.
    /// </summary>
    public async Task<IReadOnlyList<SigningKeyResource>> ListAsync(IConfigTransaction transaction, string environment,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(transaction);
        await EnsureEnvironmentAsync(transaction, environment, ct);
        return [.. Sorted(await ReadAllAsync(transaction, environment, ct)).Select(k => Resource(environment, k.Kid, k.Document))];
    }

    /// <summary>
    /// Yeni etkin anahtarı ekler. <c>kid</c> çakışırsa (<c>TryInsert</c> false) en çok <see cref="MaxKidRetries"/> kez
    /// yeniden üretir; hepsi çakışırsa <see cref="InvalidOperationException"/> (500 ERR-600).
    /// </summary>
    private async Task<(string Kid, SigningKeyDocument Document)> InsertActiveAsync(IConfigTransaction transaction,
        string environment, string actor, CancellationToken ct)
    {
        var createdAt = time.GetUtcNow();
        for (var attempt = 0; ; attempt++)
        {
            var pair = Generator();
            SigningKeyDocument document;
            try
            {
                document = new SigningKeyDocument
                {
                    CreatedAt = createdAt,
                    CreatedBy = actor,
                    Active = true,
                    PrivateKey = ProtectPrivateKey(protector, environment, pair.Kid, pair.Pkcs8PrivateKey),
                    PublicKey = Convert.ToBase64String(pair.SubjectPublicKeyInfo),
                };
            }
            finally
            {
                // Düz özel anahtar zarflandıktan sonra bellekte tutulmaz.
                CryptographicOperations.ZeroMemory(pair.Pkcs8PrivateKey);
            }

            if (await transaction.TryInsertDocumentAsync(Write(environment, pair.Kid, document), ct))
            {
                return (pair.Kid, document);
            }

            if (attempt == MaxKidRetries)
            {
                throw new InvalidOperationException("No unique signing key id could be allocated.");
            }
        }
    }

    private async Task<List<StoredKey>> ReadAllAsync(IConfigTransaction transaction, string environment,
        CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrEmpty(environment);
        var stored = await transaction.ListDocumentsAsync(DocumentKinds.SigningKey, environment, ct);
        return [.. stored.Select(s => new StoredKey(s.Id, s, SigningKeyDocument.Read(s, logger)))];
    }

    // created_at azalan, eşitlikte kid ordinal: liste sırası ve döndürmede "en yeni etkin" seçimi aynı kuraldır.
    private static List<StoredKey> Sorted(List<StoredKey> keys) =>
        [.. keys.OrderByDescending(k => k.Document.CreatedAt).ThenBy(k => k.Kid, StringComparer.Ordinal)];

    private static async Task EnsureEnvironmentAsync(IConfigTransaction transaction, string environment,
        CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrEmpty(environment);
        if (await transaction.GetDocumentAsync(DocumentKinds.Environment, "", environment, ct) is null)
        {
            throw new ManagementProblemException(ManagementErrors.NotFound);
        }
    }

    private static string Actor(HttpContext context) => context.User.FindFirst(AccessClaims.Actor)?.Value
        ?? throw new InvalidOperationException("The caller has no actor claim.");

    private static DocumentWrite Write(string environment, string kid, SigningKeyDocument document) =>
        new(DocumentKinds.SigningKey, environment, kid, DocumentKinds.CurrentVersion, document.ToJson());

    private static string Target(string environment, string kid) => DocumentKinds.SigningKey + "/" + environment + "/" + kid;

    private static SigningKeyResource Resource(string environment, string kid, SigningKeyDocument document) => new()
    {
        Kid = kid,
        Environment = environment,
        Algorithm = IdentitySetRules.SigningAlgorithm,
        CreatedAt = document.CreatedAt,
        Active = document.Active,
    };

    private readonly record struct StoredKey(string Kid, StoredDocument Stored, SigningKeyDocument Document);
}
