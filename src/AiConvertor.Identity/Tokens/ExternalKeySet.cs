using System.Buffers;
using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text.Json;
using AiConvertor.Core.Security;
using Microsoft.IdentityModel.Tokens;

namespace AiConvertor.Identity.Tokens;

/// <summary>
/// Dış kimlik sağlayıcısının JWKS belgesinden (RFC 7517) kurulmuş değişmez doğrulama anahtarları (docs/kimlik.md "Dış
/// kimlik sağlayıcısının token'ları"). Anahtarlar <see cref="TryParse"/>'ta <c>kid</c> başına bir kez kurulur ve küme
/// ömrünce tutulur; doğrulama anahtar içe aktarmaz.
/// </summary>
/// <remarks>
/// Küme iş parçacıkları arasında paylaşılır. Yeni JWKS yeni bir kümeyle gelir; eski kümenin anahtarları dispose edilmez,
/// çünkü uçuştaki doğrulamalar onları kullanıyor olabilir.
/// </remarks>
public sealed class ExternalKeySet
{
    /// <summary>Kabul edilen en büyük belge (bayt).</summary>
    public const int MaxDocumentBytes = 65_536;

    /// <summary>Belgedeki en çok anahtar girdisi (atlananlar dahil).</summary>
    public const int MaxKeys = 64;

    internal const int MaxKidLength = 256;

    private const int MinRsaBits = 2_048;
    private const int MaxRsaBits = 8_192;

    // RFC 7518 §6.2.2, §6.3.2 ve §6.4: özel anahtar parçaları. Yayımlanmış bir belgede bulunmaları belgenin güvenilmez
    // olduğunu gösterir; herhangi biri kümeyi reddeder.
    private static readonly FrozenSet<string> PrivateMembers =
        new[] { "d", "p", "q", "dp", "dq", "qi", "oth", "k" }.ToFrozenSet(StringComparer.Ordinal);

    private readonly FrozenDictionary<string, ExternalKey> _keys;

    private ExternalKeySet(FrozenDictionary<string, ExternalKey> keys, int importCount)
    {
        _keys = keys;
        KeyImportCount = importCount;
    }

    /// <summary>Kabul edilen (atlanmamış) anahtar sayısı.</summary>
    public int Count => _keys.Count;

    /// <summary>Kurulan anahtar sayısı (test gözlemi); yalnız <see cref="TryParse"/> anahtar kurar.</summary>
    internal int KeyImportCount { get; }

    /// <summary><paramref name="kid"/>'li (ordinal) bir anahtar kümede var mı.</summary>
    public bool Contains(string kid)
    {
        ArgumentNullException.ThrowIfNull(kid);
        return _keys.ContainsKey(kid);
    }

    internal bool TryGetKey(string kid, [NotNullWhen(true)] out ExternalKey? key) => _keys.TryGetValue(kid, out key);

    /// <summary><c>ExternalKeySet { Count = n }</c>; anahtar içermez.</summary>
    public override string ToString() => string.Create(CultureInfo.InvariantCulture, $"ExternalKeySet {{ Count = {Count} }}");

    /// <summary>
    /// JWKS'i katı okur ve kabul edilen anahtarları kurar. Belge tehlikeli ya da bozuksa false döner; desteklenmeyen
    /// anahtarlar atlanır (kurallar docs/kimlik.md "Anahtar kümesi"nde). Geçerli anahtarı olmayan küme geçerlidir. Her
    /// anahtar kümeye konmadan önce tek iş parçacığında ısıtılır (<see cref="KeyWarmup"/>); ısıtılamayan anahtar belgeyi
    /// reddettirir. İstisna fırlatmaz.
    /// </summary>
    public static bool TryParse(ReadOnlySpan<byte> json, [NotNullWhen(true)] out ExternalKeySet? keySet) =>
        TryParse(json, KeyWarmup.Warm, out keySet);

    /// <summary><see cref="TryParse(ReadOnlySpan{byte}, out ExternalKeySet?)"/>; ısıtma işlemi verilir (test seam'i).</summary>
    internal static bool TryParse(
        ReadOnlySpan<byte> json,
        Action<AsymmetricAlgorithm> warm,
        [NotNullWhen(true)] out ExternalKeySet? keySet)
    {
        keySet = null;
        if (json.Length > MaxDocumentBytes || !TryReadDocument(json, out var candidates))
        {
            return false;
        }

        var keys = new Dictionary<string, ExternalKey>(candidates.Count, StringComparer.Ordinal);
        foreach (var candidate in candidates)
        {
            if (!TryImport(candidate, warm, out var key))
            {
                // Kurulan anahtarlar hiç paylaşılmadı; hemen bırakılır.
                foreach (var created in keys.Values)
                {
                    created.Release();
                }

                return false;
            }

            keys.Add(candidate.Kid, key);
        }

        keySet = new ExternalKeySet(keys.ToFrozenDictionary(StringComparer.Ordinal), keys.Count);
        return true;
    }

    // Kök { "keys": [ … ] }'dir. Utf8JsonReader'ın varsayılanı yorumu, sondaki virgülü ve kökten sonraki içeriği reddeder.
    private static bool TryReadDocument(ReadOnlySpan<byte> json, out List<Candidate> candidates)
    {
        candidates = [];
        var reader = new Utf8JsonReader(json);
        try
        {
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return false;
            }

            var names = new HashSet<string>(StringComparer.Ordinal);
            var kids = new HashSet<string>(StringComparer.Ordinal);
            var hasKeys = false;
            while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
            {
                if (!names.Add(reader.GetString()!))
                {
                    return false;
                }

                if (!reader.ValueTextEquals("keys"u8))
                {
                    reader.Skip();
                    continue;
                }

                hasKeys = true;
                if (!reader.Read() || reader.TokenType != JsonTokenType.StartArray)
                {
                    return false;
                }

                var entries = 0;
                while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
                {
                    if (++entries > MaxKeys || !TryReadKey(ref reader, kids, out var candidate))
                    {
                        return false;
                    }

                    if (candidate is { } accepted)
                    {
                        candidates.Add(accepted);
                    }
                }
            }

            return hasKeys && reader.TokenType == JsonTokenType.EndObject && !reader.Read();
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            // InvalidOperationException: dize geçersiz UTF-8.
            return false;
        }
    }

    // false: küme reddedilir. true ve null aday: anahtar atlanır.
    private static bool TryReadKey(ref Utf8JsonReader reader, HashSet<string> kids, out Candidate? candidate)
    {
        candidate = null;
        if (reader.TokenType != JsonTokenType.StartObject)
        {
            return false;
        }

        var names = new HashSet<string>(StringComparer.Ordinal);
        string? kty = null, use = null, alg = null, kid = null, crv = null, n = null, e = null, x = null, y = null;
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            var name = reader.GetString()!;
            if (!names.Add(name) || PrivateMembers.Contains(name))
            {
                return false;
            }

            var ok = name switch
            {
                "kty" => ExternalTokens.TryReadString(ref reader, out kty),
                "use" => ExternalTokens.TryReadString(ref reader, out use),
                "alg" => ExternalTokens.TryReadString(ref reader, out alg),
                "kid" => ExternalTokens.TryReadString(ref reader, out kid),
                "crv" => ExternalTokens.TryReadString(ref reader, out crv),
                "n" => ExternalTokens.TryReadString(ref reader, out n),
                "e" => ExternalTokens.TryReadString(ref reader, out e),
                "x" => ExternalTokens.TryReadString(ref reader, out x),
                "y" => ExternalTokens.TryReadString(ref reader, out y),
                _ => reader.TrySkip(),
            };
            if (!ok)
            {
                return false;
            }
        }

        // Yinelenen kid atlanan girdiler arasında da reddedilir: anahtar seçimi kid'le yapılır ve belirsiz olmamalı.
        if (kty is null || (kid is not null && !kids.Add(kid)))
        {
            return false;
        }

        byte[] first, second;
        switch (kty)
        {
            case "RSA":
                if (n is null || e is null || !TryDecode(n, out first) || !TryDecode(e, out second))
                {
                    return false;
                }

                break;
            case "EC":
                if (crv is null || x is null || y is null || !TryDecode(x, out first) || !TryDecode(y, out second))
                {
                    return false;
                }

                break;
            default:
                // oct (k'sız), OKP ve bilinmeyen tür atlanır.
                return true;
        }

        if ((use is not null && use is not "sig") || !IsKid(kid) || !TryClassify(kty, crv, ref first, ref second, out var type)
            || (alg is not null && !ExternalKey.Fits(type, alg)))
        {
            return true;
        }

        candidate = new Candidate(kid, type, alg, first, second);
        return true;
    }

    // RSA: modül 2048–8192 bit (baştaki sıfır baytlar atılır) ve geçerli üs (IsExponent). EC: P-256 ya da P-384 ve eğri
    // uzunluğunda x, y.
    private static bool TryClassify(string kty, string? crv, ref byte[] first, ref byte[] second, out ExternalKeyType type)
    {
        type = ExternalKeyType.Rsa;
        if (kty is "RSA")
        {
            first = first.AsSpan().TrimStart((byte)0).ToArray();
            var bits = first.Length == 0 ? 0 : ((first.Length - 1) * 8) + 32 - BitOperations.LeadingZeroCount((uint)first[0]);
            return bits is >= MinRsaBits and <= MaxRsaBits && IsExponent(second);
        }

        (type, var length) = crv switch
        {
            "P-256" => (ExternalKeyType.EcP256, 32),
            "P-384" => (ExternalKeyType.EcP384, 48),
            _ => (ExternalKeyType.Rsa, 0),
        };
        return length > 0 && first.Length == length && second.Length == length;
    }

    private static bool TryImport(Candidate candidate, Action<AsymmetricAlgorithm> warm, [NotNullWhen(true)] out ExternalKey? key)
    {
        key = null;
        AsymmetricAlgorithm? created = null;
        try
        {
            if (candidate.Type is ExternalKeyType.Rsa)
            {
                created = RSA.Create(new RSAParameters { Modulus = candidate.First, Exponent = candidate.Second });
            }
            else
            {
                var curve = candidate.Type is ExternalKeyType.EcP256 ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384;
                created = ECDsa.Create(new ECParameters { Curve = curve, Q = new ECPoint { X = candidate.First, Y = candidate.Second } });
            }

            // Küme yayımlanınca anahtar eşzamanlı doğrulamalarda paylaşılır; ilk kullanım burada, tek iş parçacığındadır.
            // Isıtmanın istisnası anahtarı kurmaz (aşağıdaki catch).
            warm(created);
            SecurityKey securityKey = created is RSA rsa
                ? new RsaSecurityKey(rsa) { KeyId = candidate.Kid }
                : new ECDsaSecurityKey((ECDsa)created) { KeyId = candidate.Kid };
            key = new ExternalKey(candidate.Kid, candidate.Type, candidate.Algorithm, created, securityKey);
            created = null;
            return true;
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or PlatformNotSupportedException)
        {
            // Eğri üzerinde olmayan nokta, içe aktarılamayan RSA parametreleri ya da ısıtılamayan anahtar: bozuk belge.
            return false;
        }
        finally
        {
            created?.Dispose();
        }
    }

    // RFC 7518 §6.3.1.2 ve §2 (Base64urlUInt): e en kısa yazımdır, baştaki sıfır bayt yoktur. 1–4 bayt, tek ve ≥ 3 olmalıdır:
    // çift üs RSA'da geçersizdir, e = 1 imzayı anlamsız kılar.
    private static bool IsExponent(ReadOnlySpan<byte> exponent)
    {
        if (exponent.Length is 0 or > 4 || exponent[0] == 0)
        {
            return false;
        }

        var value = 0u;
        foreach (var b in exponent)
        {
            value = (value << 8) | b;
        }

        return (value & 1) == 1 && value >= 3;
    }

    // Kural ExternalTokens.TryDecode'dadır (token parçalarıyla ortak); anahtar baytları küme ömrünce tutulduğu için kopyalanır.
    private static bool TryDecode(string value, out byte[] bytes)
    {
        bytes = [];
        if (!ExternalTokens.TryDecode(value, out var buffer, out var length))
        {
            return false;
        }

        bytes = buffer.AsSpan(0, length).ToArray();
        ArrayPool<byte>.Shared.Return(buffer);
        return true;
    }

    private static bool IsKid([NotNullWhen(true)] string? kid) =>
        kid is { Length: > 0 and <= MaxKidLength } && !kid.AsSpan().ContainsAnyExceptInRange(' ', '~');

    // Okunmuş, kurallardan geçmiş ama henüz kurulmamış anahtar. RSA'da first = n, second = e; EC'de x ve y.
    private readonly record struct Candidate(string Kid, ExternalKeyType Type, string? Algorithm, byte[] First, byte[] Second);
}

/// <summary>Kabul edilen anahtarın türü; algoritma ailesini belirler.</summary>
internal enum ExternalKeyType
{
    Rsa,
    EcP256,
    EcP384,
}

/// <summary>Kurulmuş bir dış anahtar ve onunla doğrulamanın kütüphane parametreleri (bir kez kurulur).</summary>
internal sealed class ExternalKey
{
    private static readonly string[] RsaAlgorithms =
    [
        SecurityAlgorithms.RsaSha256, SecurityAlgorithms.RsaSha384, SecurityAlgorithms.RsaSha512,
        SecurityAlgorithms.RsaSsaPssSha256, SecurityAlgorithms.RsaSsaPssSha384, SecurityAlgorithms.RsaSsaPssSha512,
    ];

    private readonly AsymmetricAlgorithm _crypto;

    internal ExternalKey(
        string keyId, ExternalKeyType type, string? algorithm, AsymmetricAlgorithm crypto, SecurityKey securityKey)
    {
        KeyId = keyId;
        Type = type;
        Algorithm = algorithm;
        _crypto = crypto;
        Parameters = new TokenValidationParameters
        {
            IssuerSigningKey = securityKey,
            TryAllIssuerSigningKeys = false,
            ValidAlgorithms = algorithm is not null ? [algorithm] : Family(type),
            RequireSignedTokens = true,

            // Yayıncı, hedef kitle ve süre ExternalTokens'ta ordinal ve "now" ile denetlenir; typ da (ASCII büyük/küçük
            // harf duyarsız). Kütüphane yalnız imzayı ve algoritmayı doğrular.
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = false,
            RequireExpirationTime = false,

            // Geçersiz token saldırganın denetimindedir; her ret kütüphanenin olay kaynağına yazılmaz.
            LogValidationExceptions = false,
        };
    }

    /// <summary>Anahtarın <c>kid</c>'i.</summary>
    internal string KeyId { get; }

    internal ExternalKeyType Type { get; }

    /// <summary>JWK'daki <c>alg</c>; yoksa null (aile içindeki her algoritma).</summary>
    internal string? Algorithm { get; }

    internal TokenValidationParameters Parameters { get; }

    /// <summary>Token'ın <c>alg</c>'ı bu anahtarla kullanılabilir mi: aile ve JWK'daki <c>alg</c> uymalı.</summary>
    internal bool Accepts(string algorithm) =>
        Fits(Type, algorithm) && (Algorithm is null || string.Equals(Algorithm, algorithm, StringComparison.Ordinal));

    /// <summary>Algoritma anahtar türünün ailesinde mi: RS*/PS* → RSA, ES256 → P-256, ES384 → P-384.</summary>
    internal static bool Fits(ExternalKeyType type, string algorithm) => type switch
    {
        ExternalKeyType.Rsa => RsaAlgorithms.Contains(algorithm, StringComparer.Ordinal),
        ExternalKeyType.EcP256 => algorithm is SecurityAlgorithms.EcdsaSha256,
        _ => algorithm is SecurityAlgorithms.EcdsaSha384,
    };

    internal void Release() => _crypto.Dispose();

    private static string[] Family(ExternalKeyType type) => type switch
    {
        ExternalKeyType.Rsa => RsaAlgorithms,
        ExternalKeyType.EcP256 => [SecurityAlgorithms.EcdsaSha256],
        _ => [SecurityAlgorithms.EcdsaSha384],
    };
}
