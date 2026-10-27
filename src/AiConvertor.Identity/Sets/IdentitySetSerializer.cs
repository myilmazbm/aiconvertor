using System.Buffers;
using System.Buffers.Text;
using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Sync;
using AiConvertor.Identity.Credentials;
using AiConvertor.Identity.Tokens;

namespace AiConvertor.Identity.Sets;

/// <summary>
/// Kimlik kümesini kanonik yazar ve katı okur (docs/kimlik.md "Kimlik kümesi", "Doğrulama kuralları"). Okuma kuralları
/// numara sırasıyla uygulanır ve ilk hatada durur; hata metni sabittir ve girdideki değeri içermez.
/// </summary>
public static class IdentitySetSerializer
{
    internal const string TooLargeMessage = "Identity set exceeds the size limit.";
    internal const string SchemaMessage = "Identity set is not valid JSON or does not match the schema.";
    internal const string SchemaVersionMessage = "Identity set schema version is not supported.";
    internal const string EnvironmentMessage = "Identity set environment or generation is not valid.";
    internal const string ConsumerMessage = "Identity set has an invalid, duplicate or empty consumer.";
    internal const string TooManyConsumersMessage = "Identity set has too many consumers.";
    internal const string CredentialMessage = "Identity set has an invalid credential.";
    internal const string DuplicateCredentialMessage = "Identity set has duplicate credential ids.";
    internal const string CredentialsPerTypeMessage = "Identity set has too many credentials of a type for a consumer.";
    internal const string TokenLifetimeMessage = "Identity set has an invalid client token lifetime.";
    internal const string SigningKeysMessage = "Identity set has invalid or too many signing keys.";
    internal const string SigningKeyEntryMessage = "Identity set has an invalid signing key entry.";
    internal const string ActiveKeyMessage = "Identity set must have exactly one active signing key.";

    private static readonly SearchValues<char> Base64Chars =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=");

    // Tür adı → IdentitySetRules.CredentialTypes'taki sırası; tür başına sayım bu sırayla tutulur.
    private static readonly FrozenDictionary<string, int> TypeIndexes = IdentitySetRules.CredentialTypes
        .Select((type, index) => KeyValuePair.Create(type, index))
        .ToFrozenDictionary(StringComparer.Ordinal);

    /// <summary>
    /// Kümeyi kanonik yazar: tüketiciler, kimlik bilgileri ve imza anahtarları id'ye ya da <c>kid</c>'e göre ordinal
    /// sıralıdır; null alanlar yazılmaz; <c>token_ttl_seconds</c> yalnız <c>client</c>'ta, <c>private_key</c> yalnız etkin,
    /// <c>public_key</c> yalnız pasif anahtarda yazılır. Küme doğrulanmaz; aynı küme her zaman aynı baytları verir.
    /// </summary>
    public static byte[] Write(IdentitySet set)
    {
        ArgumentNullException.ThrowIfNull(set);
        var canonical = new IdentitySet
        {
            Environment = set.Environment,
            Generation = set.Generation,
            Consumers = [.. set.Consumers.OrderBy(c => c.Id, StringComparer.Ordinal).Select(Canonical)],
            SigningKeys = [.. set.SigningKeys.OrderBy(k => k.Kid, StringComparer.Ordinal).Select(Canonical)],
        };
        return JsonSerializer.SerializeToUtf8Bytes(canonical, IdentitySetJsonContext.Default.IdentitySet);
    }

    /// <summary>
    /// Kümeyi katı okur. Başarısızlıkta <paramref name="error"/> ilk ihlal edilen kuralın sabit metnidir; girdi yüzünden
    /// istisna fırlatılmaz. İmza anahtarlarının kriptografik içeriği burada değil, dizin kurulurken denetlenir.
    /// </summary>
    public static bool TryRead(
        ReadOnlySpan<byte> json,
        [NotNullWhen(true)] out IdentitySet? set,
        [NotNullWhen(false)] out string? error)
    {
        set = null;
        if (json.Length > SyncProtocol.MaxIdentitySetBytes)
        {
            error = TooLargeMessage;
            return false;
        }

        IdentitySet? parsed;
        try
        {
            parsed = JsonSerializer.Deserialize(json, IdentitySetJsonContext.Default.IdentitySet);
        }
        catch (JsonException)
        {
            // İstisna mesajı girdideki değeri içerebilir; taşınmaz.
            error = SchemaMessage;
            return false;
        }

        if (parsed is null || HasNullElement(parsed))
        {
            error = SchemaMessage;
            return false;
        }

        error = Validate(parsed);
        if (error is not null)
        {
            return false;
        }

        set = parsed;
        return true;
    }

    private static IdentitySetConsumer Canonical(IdentitySetConsumer consumer) => new()
    {
        Id = consumer.Id,
        Credentials = [.. consumer.Credentials.OrderBy(c => c.Id, StringComparer.Ordinal).Select(Canonical)],
    };

    private static ConsumerCredential Canonical(ConsumerCredential credential) => new()
    {
        Id = credential.Id,
        Type = credential.Type,
        Hash = credential.Hash,
        TokenTtlSeconds = IsClient(credential) ? credential.TokenTtlSeconds : null,
    };

    private static SigningKeyEntry Canonical(SigningKeyEntry key) => new()
    {
        Kid = key.Kid,
        Active = key.Active,
        PrivateKey = key.Active ? key.PrivateKey : null,
        PublicKey = key.Active ? null : key.PublicKey,
    };

    // RespectNullableAnnotations liste öğelerini kapsamaz; null öğe şema ihlalidir (kural 2).
    private static bool HasNullElement(IdentitySet set)
    {
        foreach (var consumer in set.Consumers)
        {
            if (consumer is null || consumer.Credentials.Any(c => c is null))
            {
                return true;
            }
        }

        return set.SigningKeys.Any(k => k is null);
    }

    private static string? Validate(IdentitySet set)
    {
        if (set.SchemaVersion != IdentitySetRules.SchemaVersion)
        {
            return SchemaVersionMessage;
        }

        if (!ConfigNames.IsIdentifier(set.Environment) || set.Generation < 1)
        {
            return EnvironmentMessage;
        }

        return ValidateConsumers(set.Consumers)
            ?? ValidateCredentials(set.Consumers)
            ?? ValidateCredentialCounts(set.Consumers)
            ?? ValidateTokenLifetimes(set.Consumers)
            ?? ValidateSigningKeys(set.SigningKeys, set.Consumers.Any(c => c.Credentials.Any(IsClient)));
    }

    // Kural 5.
    private static string? ValidateConsumers(IReadOnlyList<IdentitySetConsumer> consumers)
    {
        if (consumers.Count > IdentitySetRules.MaxConsumers)
        {
            return TooManyConsumersMessage;
        }

        var ids = new HashSet<string>(consumers.Count, StringComparer.Ordinal);
        foreach (var consumer in consumers)
        {
            if (!ConfigNames.IsIdentifier(consumer.Id) || !ids.Add(consumer.Id) || consumer.Credentials.Count is 0)
            {
                return ConsumerMessage;
            }
        }

        return null;
    }

    // Kural 6: id, tür ve özet biçimi; id bütün kümede benzersizdir.
    private static string? ValidateCredentials(IReadOnlyList<IdentitySetConsumer> consumers)
    {
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var credential in consumers.SelectMany(c => c.Credentials))
        {
            if (!CredentialSecrets.IsCredentialId(credential.Id)
                || !TypeIndexes.ContainsKey(credential.Type)
                || !CredentialSecrets.IsHashFormat(credential.Hash))
            {
                return CredentialMessage;
            }

            if (!ids.Add(credential.Id))
            {
                return DuplicateCredentialMessage;
            }
        }

        return null;
    }

    // Kural 7: (tüketici, tür) başına en çok MaxCredentialsPerType.
    private static string? ValidateCredentialCounts(IReadOnlyList<IdentitySetConsumer> consumers)
    {
        Span<int> counts = stackalloc int[IdentitySetRules.CredentialTypes.Count];
        foreach (var consumer in consumers)
        {
            counts.Clear();
            foreach (var credential in consumer.Credentials)
            {
                if (++counts[TypeIndexes[credential.Type]] > IdentitySetRules.MaxCredentialsPerType)
                {
                    return CredentialsPerTypeMessage;
                }
            }
        }

        return null;
    }

    // Kural 8: ömür yalnız client'ta ve zorunlu.
    private static string? ValidateTokenLifetimes(IReadOnlyList<IdentitySetConsumer> consumers)
    {
        foreach (var credential in consumers.SelectMany(c => c.Credentials))
        {
            var valid = IsClient(credential)
                ? credential.TokenTtlSeconds is >= IdentitySetRules.MinTokenTtlSeconds
                    and <= IdentitySetRules.MaxTokenTtlSeconds
                : credential.TokenTtlSeconds is null;
            if (!valid)
            {
                return TokenLifetimeMessage;
            }
        }

        return null;
    }

    // Kural 9, 10 ve 11.
    private static string? ValidateSigningKeys(IReadOnlyList<SigningKeyEntry> keys, bool hasClient)
    {
        if (keys.Count > IdentitySetRules.MaxSigningKeys)
        {
            return SigningKeysMessage;
        }

        var kids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var key in keys)
        {
            if (!SigningKeyMaterial.IsKid(key.Kid) || !kids.Add(key.Kid))
            {
                return SigningKeysMessage;
            }
        }

        foreach (var key in keys)
        {
            var valid = key.Active
                ? IsBase64(key.PrivateKey) && key.PublicKey is null
                : IsBase64(key.PublicKey) && key.PrivateKey is null;
            if (!valid)
            {
                return SigningKeyEntryMessage;
            }
        }

        var active = keys.Count(k => k.Active);
        return active != 1 && (keys.Count > 0 || hasClient) ? ActiveKeyMessage : null;
    }

    // Sabit desen eşleşmesi ordinaldir.
    private static bool IsClient(ConsumerCredential credential) => credential.Type is IdentitySetRules.ClientCredential;

    // Standart, dolgulu base64; boşluk kabul edilmez (Base64.IsValid boşluğu yok sayar).
    private static bool IsBase64(string? value) =>
        value is { Length: > 0 } && !value.AsSpan().ContainsAnyExcept(Base64Chars) && Base64.IsValid(value);
}
