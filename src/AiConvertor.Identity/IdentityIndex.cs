using System.Buffers;
using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using AiConvertor.Core.Security;
using AiConvertor.Core.Sync;
using AiConvertor.Identity.Credentials;
using AiConvertor.Identity.Sets;
using AiConvertor.Identity.Tokens;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AiConvertor.Identity;

/// <summary>
/// Bir ortamın kimlik kümesinden derlenmiş değişmez dizin (docs/kimlik.md "Kimlik dizini"). Kimlik bilgilerini sabit
/// zamanlı doğrular; imza anahtarlarını, token doğrulama parametrelerini ve JWKS'i bir kez kurar. Erişim token'ı üretimi
/// ve doğrulaması <see cref="AccessTokens"/>'tadır.
/// </summary>
/// <remarks>
/// Dizin değişmezdir ve iş parçacıkları arasında paylaşılır. Yeni nesil yeni bir dizinle gelir; eski dizinin anahtarları
/// dispose edilmez, çünkü uçuştaki istekler onları kullanıyor olabilir.
/// </remarks>
public sealed class IdentityIndex
{
    internal const string InvalidSigningKeyMessage = "Identity set has an invalid signing key.";

    internal const string IssuerPrefix = "urn:aiconvertor:env:";

    // Bilinmeyen id'de de bir özet karşılaştırılır: yanıt süresi id'nin varlığını açığa vurmasın.
    private static readonly string DummyHash = CredentialSecrets.Hash("aiconvertor:identity-index:dummy");

    // API anahtarının secret parçasının alfabesi (CredentialSecrets'teki biçim).
    private static readonly SearchValues<char> Base64UrlChars =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");

    // İstek yolundaki aramalar id'yi dilim olarak verir; id için string ayrılmaz.
    private readonly FrozenDictionary<string, Secret<CredentialMatch>>.AlternateLookup<ReadOnlySpan<char>> _apiKeys;
    private readonly FrozenDictionary<string, Secret<CredentialMatch>[]> _passwords;
    private readonly FrozenDictionary<string, Secret<ClientIdentity>>.AlternateLookup<ReadOnlySpan<char>> _clients;

    private IdentityIndex(
        string environment,
        long generation,
        FrozenDictionary<string, Secret<CredentialMatch>> apiKeys,
        FrozenDictionary<string, Secret<CredentialMatch>[]> passwords,
        FrozenDictionary<string, Secret<ClientIdentity>> clients,
        ECDsaSecurityKey[] keys,
        ECDsaSecurityKey? activeKey,
        byte[] jwks,
        int warmedKeyCount)
    {
        Environment = environment;
        Generation = generation;
        Issuer = IssuerPrefix + environment;
        _apiKeys = apiKeys.GetAlternateLookup<ReadOnlySpan<char>>();
        _passwords = passwords;
        _clients = clients.GetAlternateLookup<ReadOnlySpan<char>>();
        JwksJson = jwks;
        WarmedKeyCount = warmedKeyCount;
        HasValidationKeys = keys.Length > 0;
        SigningCredentials = activeKey is null ? null : new SigningCredentials(activeKey, SecurityAlgorithms.EcdsaSha256);

        // Saat yalnız çağıranın verdiği "now"dır: kütüphane süre denetimi yapmaz, üretimde varsayılan zaman yazmaz.
        Handler = new JsonWebTokenHandler
        {
            MaximumTokenSizeInBytes = AccessTokens.MaxTokenLength,
            SetDefaultTimesOnTokenCreation = false,
        };
        ValidationParameters = new TokenValidationParameters
        {
            ValidIssuer = Issuer,
            ValidAudience = Issuer,
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = false,
            RequireExpirationTime = false,
            ValidAlgorithms = [SecurityAlgorithms.EcdsaSha256],
            ValidTypes = [AccessTokens.TokenType],
            IssuerSigningKeys = keys,
            TryAllIssuerSigningKeys = false,
            RequireSignedTokens = true,

            // Geçersiz token saldırganın denetimindedir; her ret kütüphanenin olay kaynağına yazılmaz.
            LogValidationExceptions = false,
        };
    }

    /// <summary>Etkinleştirmeden önceki dizin: kimlik bilgisi ve anahtar yok; her doğrulama başarısızdır.</summary>
    public static IdentityIndex Empty { get; } = new(
        string.Empty,
        0,
        FrozenDictionary<string, Secret<CredentialMatch>>.Empty,
        FrozenDictionary<string, Secret<CredentialMatch>[]>.Empty,
        FrozenDictionary<string, Secret<ClientIdentity>>.Empty,
        [],
        null,
        "{\"keys\":[]}"u8.ToArray(),
        0);

    /// <summary>Dizinin ortamı (<see cref="Empty"/>'de boş).</summary>
    public string Environment { get; }

    /// <summary>Dizinin kurulduğu kümenin kimlik nesli (<see cref="Empty"/>'de 0).</summary>
    public long Generation { get; }

    /// <summary>Erişim token'larının <c>iss</c> ve <c>aud</c> değeri: <c>urn:aiconvertor:env:&lt;ortam&gt;</c>.</summary>
    public string Issuer { get; }

    /// <summary>Token imzalayan etkin anahtar var mı.</summary>
    public bool HasActiveSigningKey => SigningCredentials is not null;

    /// <summary>Etkin ve pasif anahtarların JWKS'i (<see cref="JwksWriter.TryWrite"/> çıktısı); <c>d</c> içermez.</summary>
    public ReadOnlyMemory<byte> JwksJson { get; }

    internal JsonWebTokenHandler Handler { get; }

    internal TokenValidationParameters ValidationParameters { get; }

    internal SigningCredentials? SigningCredentials { get; }

    internal bool HasValidationKeys { get; }

    /// <summary>Kurulumda ısıtılan imza anahtarı sayısı (test gözlemi; <see cref="KeyWarmup"/>): kurulan anahtarların hepsi.</summary>
    internal int WarmedKeyCount { get; }

    /// <summary>Test kancası: her özet karşılaştırmasından önce çağrılır. Üretimde null'dır.</summary>
    internal Action? SecretCompared { get; set; }

    /// <summary>
    /// Kümeden dizin kurar. Küme <see cref="IdentitySetSerializer.TryRead"/>'den gelir; burada imza anahtarlarının
    /// kriptografik içeriği denetlenir. Bir anahtarın <c>kid</c>'i 16 küçük harf hex değilse ya da yineleniyorsa, anahtar
    /// çözülemez, içe aktarılamaz ya da P-256 değilse, ya da birden çok etkin anahtar varsa false ve sabit hata
    /// (<c>Identity set has an invalid signing key.</c>) döner. Yinelenen kimlik bilgisi ya da tüketici ve geçersiz istemci
    /// ömrü de okuyucunun metniyle reddedilir (fail-closed). İmza anahtarları dizin kurulmadan önce tek iş parçacığında
    /// ısıtılır (<see cref="KeyWarmup"/>); ısıtılamayan anahtar da sabit hatayla reddedilir. Başarısızlıkta kurulan
    /// anahtarlar bırakılır.
    /// </summary>
    public static bool TryCreate(
        IdentitySet set,
        [NotNullWhen(true)] out IdentityIndex? index,
        [NotNullWhen(false)] out string? error) =>
        TryCreate(set, KeyWarmup.Warm, out index, out error);

    /// <summary><see cref="TryCreate(IdentitySet, out IdentityIndex?, out string?)"/>; ısıtma işlemi verilir (test seam'i).</summary>
    internal static bool TryCreate(
        IdentitySet set,
        Action<AsymmetricAlgorithm> warm,
        [NotNullWhen(true)] out IdentityIndex? index,
        [NotNullWhen(false)] out string? error)
    {
        ArgumentNullException.ThrowIfNull(set);
        index = null;

        // Küme okuyucudan geçmeden de verilebilir: kid kuralı burada yeniden denetlenir, çünkü token'daki kid anahtarı seçer.
        // TryWrite her anahtarı çözer ve eğrinin P-256 olduğunu denetler; içe aktarma bu yüzden eğriyi yeniden denetlemez.
        if (!HasValidKids(set.SigningKeys)
            || !JwksWriter.TryWrite(set.SigningKeys, out var jwks)
            || !TryImportKeys(set.SigningKeys, warm, out var keys, out var active))
        {
            error = InvalidSigningKeyMessage;
            return false;
        }

        error = BuildCredentials(set.Consumers, out var apiKeys, out var passwords, out var clients);
        if (error is not null)
        {
            Release(keys);
            return false;
        }

        index = new IdentityIndex(set.Environment, set.Generation, apiKeys, passwords, clients, keys, active, jwks, keys.Length);
        return true;
    }

    /// <summary>
    /// API anahtarını doğrular: <c>aik_&lt;id&gt;_&lt;secret&gt;</c>. Biçim dışı anahtarda null; bilinmeyen id'de sahte
    /// özet karşılaştırılır ve null döner.
    /// </summary>
    public CredentialMatch? AuthenticateApiKey(ReadOnlySpan<char> key)
    {
        if (!TryParseApiKeyId(key, out var id))
        {
            return null;
        }

        var found = _apiKeys.TryGetValue(id, out var entry);
        var matches = Compare(key, found ? entry.Hash : DummyHash);
        return found && matches ? entry.Value : null;
    }

    /// <summary>
    /// Basic parolasını doğrular; kullanıcı adı tüketici id'sidir. Tüketicinin bütün <c>basic</c> özetleri erken çıkışsız
    /// karşılaştırılır; bilinmeyen tüketicide sahte özet bir kez karşılaştırılır.
    /// </summary>
    public CredentialMatch? AuthenticateBasic(string consumerId, ReadOnlySpan<char> password)
    {
        ArgumentNullException.ThrowIfNull(consumerId);
        if (!_passwords.TryGetValue(consumerId, out var entries))
        {
            Compare(password, DummyHash);
            return null;
        }

        CredentialMatch? match = null;
        foreach (var entry in entries)
        {
            if (Compare(password, entry.Hash))
            {
                match = entry.Value;
            }
        }

        return match;
    }

    /// <summary>
    /// İstemciyi <c>client_id</c> ve secret'la doğrular. Biçim dışı <c>client_id</c>'de null; bilinmeyen istemcide sahte
    /// özet karşılaştırılır ve null döner.
    /// </summary>
    public ClientIdentity? AuthenticateClient(string clientId, ReadOnlySpan<char> secret)
    {
        ArgumentNullException.ThrowIfNull(clientId);
        if (!TryParseClientId(clientId, out var id))
        {
            return null;
        }

        var found = _clients.TryGetValue(id, out var entry);
        var matches = Compare(secret, found ? entry.Hash : DummyHash);
        return found && matches ? entry.Value : null;
    }

    /// <summary>İstemciyi secret'sız arar (token iptal denetimi ve introspect için).</summary>
    public ClientIdentity? FindClient(string clientId)
    {
        ArgumentNullException.ThrowIfNull(clientId);
        return TryParseClientId(clientId, out var id) && _clients.TryGetValue(id, out var entry) ? entry.Value : null;
    }

    /// <summary><c>IdentityIndex(environment=…, generation=…)</c>; kimlik bilgisi, özet ve anahtar içermez.</summary>
    public override string ToString() =>
        string.Create(CultureInfo.InvariantCulture, $"IdentityIndex(environment={Environment}, generation={Generation})");

    // CredentialSecrets.TryParseApiKey ve TryParseClientId'nin ayırmasız eşleri: aynı biçim, id dilim olarak döner.
    private static bool TryParseApiKeyId(ReadOnlySpan<char> key, out ReadOnlySpan<char> id)
    {
        id = default;
        var start = CredentialSecrets.ApiKeyPrefix.Length;
        if (key.Length != CredentialSecrets.ApiKeyLength
            || !key.StartsWith(CredentialSecrets.ApiKeyPrefix, StringComparison.Ordinal)
            || key[start + CredentialSecrets.IdLength] != '_'
            || !CredentialFormats.IsLowerHexId(key.Slice(start, CredentialSecrets.IdLength))
            || key[(CredentialSecrets.ApiKeyLength - CredentialSecrets.SecretLength)..].ContainsAnyExcept(Base64UrlChars))
        {
            return false;
        }

        id = key.Slice(start, CredentialSecrets.IdLength);
        return true;
    }

    private static bool TryParseClientId(string clientId, out ReadOnlySpan<char> id)
    {
        id = default;
        if (clientId.Length != CredentialSecrets.ClientIdLength
            || !clientId.StartsWith(CredentialSecrets.ClientIdPrefix, StringComparison.Ordinal)
            || !CredentialFormats.IsLowerHexId(clientId.AsSpan(CredentialSecrets.ClientIdPrefix.Length)))
        {
            return false;
        }

        id = clientId.AsSpan(CredentialSecrets.ClientIdPrefix.Length);
        return true;
    }

    private static bool HasValidKids(IReadOnlyList<SigningKeyEntry> entries)
    {
        var kids = new HashSet<string>(StringComparer.Ordinal);
        return entries.All(entry => SigningKeyMaterial.IsKid(entry.Kid) && kids.Add(entry.Kid));
    }

    private bool Compare(ReadOnlySpan<char> secret, string hash)
    {
        SecretCompared?.Invoke();
        return CredentialSecrets.Matches(secret, hash);
    }

    private static string? BuildCredentials(
        IReadOnlyList<IdentitySetConsumer> consumers,
        out FrozenDictionary<string, Secret<CredentialMatch>> apiKeys,
        out FrozenDictionary<string, Secret<CredentialMatch>[]> passwords,
        out FrozenDictionary<string, Secret<ClientIdentity>> clients)
    {
        apiKeys = FrozenDictionary<string, Secret<CredentialMatch>>.Empty;
        passwords = FrozenDictionary<string, Secret<CredentialMatch>[]>.Empty;
        clients = FrozenDictionary<string, Secret<ClientIdentity>>.Empty;
        var apiKeyMap = new Dictionary<string, Secret<CredentialMatch>>(StringComparer.Ordinal);
        var passwordMap = new Dictionary<string, Secret<CredentialMatch>[]>(StringComparer.Ordinal);
        var clientMap = new Dictionary<string, Secret<ClientIdentity>>(StringComparer.Ordinal);
        var ids = new HashSet<string>(StringComparer.Ordinal);
        var consumerIds = new HashSet<string>(StringComparer.Ordinal);
        var consumerPasswords = new List<Secret<CredentialMatch>>();

        foreach (var consumer in consumers)
        {
            if (!consumerIds.Add(consumer.Id))
            {
                return IdentitySetSerializer.ConsumerMessage;
            }

            consumerPasswords.Clear();
            foreach (var credential in consumer.Credentials)
            {
                if (!CredentialSecrets.IsCredentialId(credential.Id))
                {
                    return IdentitySetSerializer.CredentialMessage;
                }

                if (!ids.Add(credential.Id))
                {
                    return IdentitySetSerializer.DuplicateCredentialMessage;
                }

                var match = new CredentialMatch(consumer.Id, credential.Id, credential.Type);
                switch (credential.Type)
                {
                    case IdentitySetRules.ApiKeyCredential:
                        apiKeyMap.Add(credential.Id, new(match, credential.Hash));
                        break;
                    case IdentitySetRules.BasicCredential:
                        consumerPasswords.Add(new(match, credential.Hash));
                        break;
                    case IdentitySetRules.ClientCredential:
                        if (credential.TokenTtlSeconds is not { } ttl
                            || ttl is < IdentitySetRules.MinTokenTtlSeconds or > IdentitySetRules.MaxTokenTtlSeconds)
                        {
                            return IdentitySetSerializer.TokenLifetimeMessage;
                        }

                        var client = new ClientIdentity(CredentialSecrets.ClientId(credential.Id), consumer.Id, credential.Id, ttl);
                        clientMap.Add(credential.Id, new(client, credential.Hash));
                        break;
                    default:
                        return IdentitySetSerializer.CredentialMessage;
                }
            }

            if (consumerPasswords.Count > 0)
            {
                passwordMap.Add(consumer.Id, [.. consumerPasswords]);
            }
        }

        apiKeys = apiKeyMap.ToFrozenDictionary(StringComparer.Ordinal);
        passwords = passwordMap.ToFrozenDictionary(StringComparer.Ordinal);
        clients = clientMap.ToFrozenDictionary(StringComparer.Ordinal);
        return null;
    }

    // Başarısızlıkta kurulan anahtarlar hiç paylaşılmadı; hemen bırakılır.
    private static bool TryImportKeys(
        IReadOnlyList<SigningKeyEntry> entries,
        Action<AsymmetricAlgorithm> warm,
        out ECDsaSecurityKey[] keys,
        out ECDsaSecurityKey? active)
    {
        keys = new ECDsaSecurityKey[entries.Count];
        active = null;
        for (var i = 0; i < entries.Count; i++)
        {
            var entry = entries[i];
            if (!TryImport(entry, warm, out var ecdsa))
            {
                Release(keys);
                return false;
            }

            keys[i] = new ECDsaSecurityKey(ecdsa) { KeyId = entry.Kid };
            if (entry.Active)
            {
                if (active is not null)
                {
                    Release(keys);
                    return false;
                }

                active = keys[i];
            }
        }

        return true;
    }

    // Dizi kısmen dolu olabilir (kurulum yarıda kaldı).
    private static void Release(ECDsaSecurityKey[] keys)
    {
        foreach (var key in keys)
        {
            key?.ECDsa.Dispose();
        }
    }

    // Etkin anahtar PKCS#8 özel anahtarından, pasif anahtar SPKI genel anahtarından içe aktarılır. Anahtar dizinde
    // paylaşılmadan önce ısıtılır; ısıtma CryptographicException verirse içe aktarma başarısızdır.
    private static bool TryImport(SigningKeyEntry entry, Action<AsymmetricAlgorithm> warm, [NotNullWhen(true)] out ECDsa? ecdsa)
    {
        ecdsa = null;
        var encoded = entry.Active ? entry.PrivateKey : entry.PublicKey;
        if (encoded is null)
        {
            return false;
        }

        var der = new byte[(encoded.Length / 4 * 3) + 3];
        var created = ECDsa.Create();
        try
        {
            if (!Convert.TryFromBase64String(encoded, der, out var length))
            {
                return false;
            }

            int read;
            if (entry.Active)
            {
                created.ImportPkcs8PrivateKey(der.AsSpan(0, length), out read);
            }
            else
            {
                created.ImportSubjectPublicKeyInfo(der.AsSpan(0, length), out read);
            }

            if (read != length)
            {
                return false;
            }

            warm(created);
            (ecdsa, created) = (created, null);
            return true;
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException)
        {
            return false;
        }
        finally
        {
            // Etkin anahtarda tampon özel anahtarı taşır.
            CryptographicOperations.ZeroMemory(der);
            created?.Dispose();
        }
    }

    // Kimlik bilgisinin özeti ve doğrulandığında döndürülen, önceden kurulmuş değer.
    private readonly record struct Secret<T>(T Value, string Hash);
}

/// <summary>Doğrulanmış API anahtarı ya da Basic parolası: tüketici, kimlik bilgisi id'si ve türü.</summary>
/// <param name="ConsumerId">Tüketici id'si.</param>
/// <param name="CredentialId">Kimlik bilgisi id'si: 32 küçük harf hex.</param>
/// <param name="Type"><c>api_key</c> ya da <c>basic</c>.</param>
public sealed record CredentialMatch(string ConsumerId, string CredentialId, string Type);

/// <summary>Kimlik dizinindeki bir OAuth2 istemcisi.</summary>
/// <param name="ClientId">İstemci kimliği: <c>cl-&lt;kimlik bilgisi id'si&gt;</c>.</param>
/// <param name="ConsumerId">İstemcinin tüketicisi.</param>
/// <param name="CredentialId">Kimlik bilgisi id'si: 32 küçük harf hex.</param>
/// <param name="TokenTtlSeconds">Erişim token'ı ömrü (saniye).</param>
public sealed record ClientIdentity(string ClientId, string ConsumerId, string CredentialId, int TokenTtlSeconds);
