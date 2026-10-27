using System.Buffers;
using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using AiConvertor.Core.Sync;
using AiConvertor.Identity.Credentials;
using Microsoft.IdentityModel.Tokens;

namespace AiConvertor.Identity.Tokens;

/// <summary>
/// ES256 erişim token'ı üretimi ve doğrulaması (docs/kimlik.md "Erişim token'ı", "Doğrulama ve iptal"; RFC 9068). JWS
/// işlemleri K-009'daki paketle yapılır; saat yalnız <c>now</c> parametresidir.
/// </summary>
public static class AccessTokens
{
    /// <summary>Saat kayması toleransı: <c>nbf</c>'den önce ve <c>exp</c>'ten sonra kabul edilen süre.</summary>
    public static readonly TimeSpan ClockSkew = TimeSpan.FromSeconds(ClockSkewSeconds);

    /// <summary>Kabul edilen en uzun token (karakter).</summary>
    public const int MaxTokenLength = 8_192;

    /// <summary>Başlıktaki <c>typ</c> (RFC 9068).</summary>
    internal const string TokenType = "at+jwt";

    private const int ClockSkewSeconds = 30;
    private const int JtiBytes = 8;

    private static readonly SearchValues<char> TokenChars =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.");

    /// <summary>
    /// İstemciye erişim token'ı üretir: başlık <c>{"alg":"ES256","kid":…,"typ":"at+jwt"}</c>; <c>iss</c> = <c>aud</c> =
    /// <see cref="IdentityIndex.Issuer"/>, <c>sub</c> = <c>client_id</c>, <c>consumer</c>, <c>iat</c> = <c>nbf</c> =
    /// <paramref name="now"/> (saniyeye aşağı yuvarlanır), <c>exp</c> = <c>iat</c> + ömür, <c>jti</c> 16 hex.
    /// </summary>
    /// <exception cref="InvalidOperationException">Dizinde etkin imza anahtarı yok.</exception>
    /// <exception cref="ArgumentOutOfRangeException">İstemcinin ömrü 60–86 400 saniye dışında.</exception>
    public static IssuedAccessToken Issue(IdentityIndex index, ClientIdentity client, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(index);
        ArgumentNullException.ThrowIfNull(client);
        var credentials = index.SigningCredentials
            ?? throw new InvalidOperationException("The identity index has no active signing key.");
        ArgumentOutOfRangeException.ThrowIfLessThan(client.TokenTtlSeconds, IdentitySetRules.MinTokenTtlSeconds);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(client.TokenTtlSeconds, IdentitySetRules.MaxTokenTtlSeconds);

        var issuedAt = DateTimeOffset.FromUnixTimeSeconds(now.ToUnixTimeSeconds()).UtcDateTime;
        Span<byte> jti = stackalloc byte[JtiBytes];
        RandomNumberGenerator.Fill(jti);
        var descriptor = new SecurityTokenDescriptor
        {
            TokenType = TokenType,
            Issuer = index.Issuer,
            Audience = index.Issuer,
            IssuedAt = issuedAt,
            NotBefore = issuedAt,
            Expires = issuedAt.AddSeconds(client.TokenTtlSeconds),
            SigningCredentials = credentials,
            Claims = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["sub"] = client.ClientId,
                ["client_id"] = client.ClientId,
                ["consumer"] = client.ConsumerId,
                ["jti"] = Convert.ToHexStringLower(jti),
            },
        };

        return new IssuedAccessToken(index.Handler.CreateToken(descriptor), client.TokenTtlSeconds);
    }

    /// <summary>
    /// Token'ı dizinle doğrular. Sıra: ön denetim (boş, <see cref="MaxTokenLength"/>'i aşan, iki noktası olmayan, base64url
    /// dışı karakterli → <c>Malformed</c>; imzasız → <c>InvalidSignature</c>), kütüphane (imza, <c>kid</c>, algoritma,
    /// <c>typ</c>, <c>iss</c>, <c>aud</c>), claim kuralları, süre (±<see cref="ClockSkew"/>) ve iptal. Dizinde doğrulama
    /// anahtarı yoksa her token <c>InvalidSignature</c>'dır. Girdi yüzünden istisna fırlatılmaz.
    /// </summary>
    public static async Task<AccessTokenResult> ValidateAsync(
        IdentityIndex index,
        string token,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(index);
        ArgumentNullException.ThrowIfNull(token);
        cancellationToken.ThrowIfCancellationRequested();

        if (!index.HasValidationKeys)
        {
            return Failed(AccessTokenFailure.InvalidSignature);
        }

        if (Precheck(token) is { } shape)
        {
            return Failed(shape);
        }

        var result = await index.Handler.ValidateTokenAsync(token, index.ValidationParameters).ConfigureAwait(false);
        return result.IsValid ? CheckClaims(index, token, now) : Failed(Map(result.Exception));
    }

    private static AccessTokenResult Failed(AccessTokenFailure failure) => new(failure, null, null, null, null, null, 0, 0);

    // Kütüphaneden önce ve ayırmasız: JWE (beş parça) ve imzasız yol kütüphaneye hiç girmez.
    private static AccessTokenFailure? Precheck(ReadOnlySpan<char> token)
    {
        if (token.IsEmpty || token.Length > MaxTokenLength || token.Count('.') != 2 || token.ContainsAnyExcept(TokenChars))
        {
            return AccessTokenFailure.Malformed;
        }

        return token.EndsWith('.') ? AccessTokenFailure.InvalidSignature : null;
    }

    // Kütüphanenin istisna türü → ret nedeni. Paket güncellemesi türü değiştirirse ret matrisi testleri kırmızıya döner.
    // SecurityTokenMalformedException, ArgumentException ve tanınmayan her istisna Malformed'dur.
    private static AccessTokenFailure Map(Exception? exception) => exception switch
    {
        SecurityTokenInvalidSignatureException
            or SecurityTokenSignatureKeyNotFoundException
            or SecurityTokenInvalidAlgorithmException => AccessTokenFailure.InvalidSignature,
        SecurityTokenInvalidIssuerException or SecurityTokenInvalidAudienceException => AccessTokenFailure.InvalidIssuer,
        SecurityTokenInvalidTypeException => AccessTokenFailure.InvalidType,
        _ => AccessTokenFailure.Malformed,
    };

    // İmza geçtikten sonra, sırayla: claim kuralları, süre, iptal.
    private static AccessTokenResult CheckClaims(IdentityIndex index, string token, DateTimeOffset now)
    {
        var first = token.IndexOf('.', StringComparison.Ordinal);
        var second = token.LastIndexOf('.');
        if (!TryReadClaims(token.AsSpan(first + 1, second - first - 1), out var claims))
        {
            return Failed(AccessTokenFailure.Malformed);
        }

        // Eşikler tam saniyedir; aşağı yuvarlanmış "now" ile karşılaştırma tam değerle karşılaştırmaya denktir. Toplama
        // claim'e değil saate yapılır: claim long sınırında taşmasın.
        var current = now.ToUnixTimeSeconds();
        if (current + ClockSkewSeconds < claims.NotBefore)
        {
            return Failed(AccessTokenFailure.NotYetValid);
        }

        if (current - ClockSkewSeconds >= claims.ExpiresAt)
        {
            return Failed(AccessTokenFailure.Expired);
        }

        var client = index.FindClient(claims.ClientId);
        if (client is null || !string.Equals(client.ConsumerId, claims.Consumer, StringComparison.Ordinal))
        {
            return Failed(AccessTokenFailure.Revoked);
        }

        return new AccessTokenResult(
            null, claims.ClientId, claims.Consumer, claims.ClientId, index.Issuer, index.Issuer, claims.IssuedAt, claims.ExpiresAt);
    }

    private static bool TryReadClaims(ReadOnlySpan<char> encodedPayload, out Claims claims)
    {
        claims = default;
        var buffer = ArrayPool<byte>.Shared.Rent(Base64Url.GetMaxDecodedLength(encodedPayload.Length));
        try
        {
            return Base64Url.TryDecodeFromChars(encodedPayload, buffer, out var written)
                && TryReadClaims(buffer.AsSpan(0, written), out claims);
        }
        catch (JsonException)
        {
            return false;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    // Kural: exp, nbf, iat tam sayı; jti 16 küçük harf hex; sub, client_id, consumer dize ve sub = client_id;
    // 0 < exp − iat ≤ 86 400. Bilinmeyen claim'ler atlanır.
    private static bool TryReadClaims(ReadOnlySpan<byte> json, out Claims claims)
    {
        claims = default;
        long? exp = null, nbf = null, iat = null;
        string? sub = null, clientId = null, consumer = null, jti = null;
        var reader = new Utf8JsonReader(json);
        if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
        {
            return false;
        }

        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            var ok = true;
            if (reader.ValueTextEquals("exp"u8))
            {
                ok = TryReadInteger(ref reader, out exp);
            }
            else if (reader.ValueTextEquals("nbf"u8))
            {
                ok = TryReadInteger(ref reader, out nbf);
            }
            else if (reader.ValueTextEquals("iat"u8))
            {
                ok = TryReadInteger(ref reader, out iat);
            }
            else if (reader.ValueTextEquals("sub"u8))
            {
                ok = TryReadString(ref reader, out sub);
            }
            else if (reader.ValueTextEquals("client_id"u8))
            {
                ok = TryReadString(ref reader, out clientId);
            }
            else if (reader.ValueTextEquals("consumer"u8))
            {
                ok = TryReadString(ref reader, out consumer);
            }
            else if (reader.ValueTextEquals("jti"u8))
            {
                ok = TryReadString(ref reader, out jti);
            }
            else
            {
                reader.Skip();
            }

            if (!ok)
            {
                return false;
            }
        }

        if (exp is not { } expiresAt || nbf is not { } notBefore || iat is not { } issuedAt
            || sub is null || clientId is null || consumer is null
            || jti is not { Length: JtiBytes * 2 } || jti.AsSpan().ContainsAnyExcept(CredentialSecrets.LowerHex)
            || !string.Equals(sub, clientId, StringComparison.Ordinal))
        {
            return false;
        }

        var lifetime = (Int128)expiresAt - issuedAt;
        if (lifetime <= 0 || lifetime > IdentitySetRules.MaxTokenTtlSeconds)
        {
            return false;
        }

        claims = new Claims(clientId, consumer, issuedAt, notBefore, expiresAt);
        return true;
    }

    private static bool TryReadInteger(ref Utf8JsonReader reader, out long? value)
    {
        value = null;
        if (!reader.Read() || reader.TokenType != JsonTokenType.Number || !reader.TryGetInt64(out var number))
        {
            return false;
        }

        value = number;
        return true;
    }

    private static bool TryReadString(ref Utf8JsonReader reader, out string? value)
    {
        value = null;
        if (!reader.Read() || reader.TokenType != JsonTokenType.String)
        {
            return false;
        }

        value = reader.GetString();
        return true;
    }

    private readonly record struct Claims(string ClientId, string Consumer, long IssuedAt, long NotBefore, long ExpiresAt);
}

/// <summary>Üretilmiş erişim token'ı ve ömrü (<c>expires_in</c>, saniye).</summary>
/// <param name="Token">JWS compact yazımı.</param>
/// <param name="ExpiresIn">Ömür (saniye).</param>
public sealed record IssuedAccessToken(string Token, int ExpiresIn)
{
    /// <summary><c>IssuedAccessToken(expires_in=&lt;saniye&gt;)</c>; token'ı içermez.</summary>
    public override string ToString() =>
        string.Create(CultureInfo.InvariantCulture, $"IssuedAccessToken(expires_in={ExpiresIn})");
}
