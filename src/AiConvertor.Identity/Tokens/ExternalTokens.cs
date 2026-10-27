using System.Buffers;
using System.Buffers.Text;
using System.Collections.Frozen;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AiConvertor.Identity.Tokens;

/// <summary>
/// Dış kimlik sağlayıcısının imzaladığı erişim token'larının doğrulaması (docs/kimlik.md "Dış kimlik sağlayıcısının
/// token'ları"; RFC 7515, 7519, 9068). İmza K-009'daki paketle, <see cref="ExternalKeySet"/>'in hazır anahtarı üzerinden
/// doğrulanır; saat yalnız <c>now</c> parametresidir.
/// </summary>
public static class ExternalTokens
{
    /// <summary>Desteklenen algoritmalar. <c>none</c>, HS* (simetrik) ve JWE hiçbir zaman desteklenmez.</summary>
    public static IReadOnlyList<string> SupportedAlgorithms { get; } = Array.AsReadOnly(
    [
        SecurityAlgorithms.RsaSha256, SecurityAlgorithms.RsaSha384, SecurityAlgorithms.RsaSha512,
        SecurityAlgorithms.RsaSsaPssSha256, SecurityAlgorithms.RsaSsaPssSha384, SecurityAlgorithms.RsaSsaPssSha512,
        SecurityAlgorithms.EcdsaSha256, SecurityAlgorithms.EcdsaSha384,
    ]);

    internal const int MaxSubjectLength = 256;

    private const string MediaTypePrefix = "application/";

    private static readonly FrozenSet<string> Supported = SupportedAlgorithms.ToFrozenSet(StringComparer.Ordinal);

    // Dolgusuz base64url alfabesi (RFC 7515 §2); token'da parçaları "." ayırır.
    private static readonly SearchValues<char> Base64UrlChars =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");

    private static readonly SearchValues<char> TokenChars =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.");

    private static readonly long MinUnixSeconds = DateTimeOffset.MinValue.ToUnixTimeSeconds();
    private static readonly long MaxUnixSeconds = DateTimeOffset.MaxValue.ToUnixTimeSeconds();

    // Ret sonuçları değişmezdir ve paylaşılır: ret yolu ayırma yapmaz.
    private static readonly ExternalTokenResult[] Failures =
        [.. Enum.GetValues<ExternalTokenFailure>().Select(f => new ExternalTokenResult(f, null, null, null, null, null))];

    private static readonly JsonWebTokenHandler Handler = new() { MaximumTokenSizeInBytes = AccessTokens.MaxTokenLength };

    /// <summary>
    /// Token'ı anahtar kümesi ve kurallarla doğrular. Sıra: ön denetim, başlık (<c>alg</c>, <c>crit</c>, <c>kid</c>,
    /// <c>typ</c>), imza parçası, <c>kid</c> ile anahtar seçimi, kütüphane (imza), gövde (<c>iss</c>, <c>aud</c>,
    /// <c>exp</c>, <c>nbf</c>, <c>sub</c>); ilk retle durur. Girdi yüzünden istisna fırlatmaz.
    /// </summary>
    public static async ValueTask<ExternalTokenResult> ValidateAsync(
        ExternalKeySet keys,
        string token,
        ExternalTokenRules rules,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(rules);
        cancellationToken.ThrowIfCancellationRequested();

        var key = Inspect(keys, token, rules, out var failure);
        if (key is null)
        {
            return Failures[(int)failure];
        }

        var result = await Handler.ValidateTokenAsync(token, key.Parameters).ConfigureAwait(false);
        return result.IsValid ? CheckClaims(token, key, rules, now) : Failures[(int)Map(result.Exception)];
    }

    internal static bool IsSupported(string algorithm) => Supported.Contains(algorithm);

    // Kütüphaneden önceki denetimler; anahtar seçilemezse null ve neden.
    private static ExternalKey? Inspect(ExternalKeySet keys, string token, ExternalTokenRules rules, out ExternalTokenFailure failure)
    {
        failure = ExternalTokenFailure.Malformed;
        var span = token.AsSpan();
        if (span.IsEmpty || span.Length > AccessTokens.MaxTokenLength || span.Count('.') != 2 || span.ContainsAnyExcept(TokenChars)
            || !TryReadHeader(span[..span.IndexOf('.')], out var header) || header.Algorithm is null)
        {
            return null;
        }

        // alg, kid'den önce denetlenir: kid'siz none token'ı da AlgorithmNotAllowed alır.
        if (!rules.AllowsAlgorithm(header.Algorithm))
        {
            failure = ExternalTokenFailure.AlgorithmNotAllowed;
            return null;
        }

        if (header.Critical || header.KeyId is null || !IsTokenType(header.Type))
        {
            return null;
        }

        if (span.EndsWith('.'))
        {
            failure = ExternalTokenFailure.InvalidSignature;
            return null;
        }

        // Anahtar yalnız kid ile seçilir; bütün anahtarlar denenmez.
        if (!keys.TryGetKey(header.KeyId, out var key))
        {
            failure = ExternalTokenFailure.UnknownKid;
            return null;
        }

        if (!key.Accepts(header.Algorithm))
        {
            failure = ExternalTokenFailure.AlgorithmNotAllowed;
            return null;
        }

        failure = ExternalTokenFailure.None;
        return key;
    }

    // RFC 7515 §4.1.9: "application/" öneki atlanabilir ve karşılaştırma ASCII büyük/küçük harf duyarsızdır.
    // OrdinalIgnoreCase değil: o, ASCII dışı harfleri de katlar ('ı' → 'I'; "applıcatıon/jwt" kabul edilirdi).
    private static bool IsTokenType(string? type)
    {
        if (type is null)
        {
            return true;
        }

        var media = type.AsSpan();
        if (media.Length >= MediaTypePrefix.Length && Ascii.EqualsIgnoreCase(media[..MediaTypePrefix.Length], MediaTypePrefix))
        {
            media = media[MediaTypePrefix.Length..];
        }

        return Ascii.EqualsIgnoreCase(media, "jwt") || Ascii.EqualsIgnoreCase(media, "at+jwt");
    }

    // Kütüphanenin istisna türü → ret nedeni. Paket güncellemesi türü değiştirirse ret matrisi testleri kırmızıya döner.
    private static ExternalTokenFailure Map(Exception? exception) => exception switch
    {
        SecurityTokenSignatureKeyNotFoundException => ExternalTokenFailure.UnknownKid,
        SecurityTokenInvalidSignatureException => ExternalTokenFailure.InvalidSignature,
        SecurityTokenInvalidAlgorithmException => ExternalTokenFailure.AlgorithmNotAllowed,
        _ => ExternalTokenFailure.Malformed,
    };

    // İmza geçtikten sonra, sırayla: gövde biçimi, iss, aud, exp, nbf, sub.
    private static ExternalTokenResult CheckClaims(string token, ExternalKey key, ExternalTokenRules rules, DateTimeOffset now)
    {
        var first = token.IndexOf('.', StringComparison.Ordinal);
        var second = token.LastIndexOf('.');
        if (!TryDecode(token.AsSpan(first + 1, second - first - 1), out var payload, out var length))
        {
            return Failures[(int)ExternalTokenFailure.Malformed];
        }

        bool read;
        Claims claims;
        try
        {
            read = TryReadClaims(payload.AsSpan(0, length), rules, out claims);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(payload);
        }

        // exp zorunludur ve DateTimeOffset aralığında olmalıdır: sonuçta ExpiresAt'e dönüşür.
        if (!read || claims.ExpiresAt is not { } exp || exp < MinUnixSeconds || exp > MaxUnixSeconds)
        {
            return Failures[(int)ExternalTokenFailure.Malformed];
        }

        var failure = Evaluate(claims, exp, rules, now);
        return failure is not ExternalTokenFailure.None
            ? Failures[(int)failure]
            : new ExternalTokenResult(
                failure,
                claims.Subject,
                claims.ClientId ?? claims.AuthorizedParty,
                key.KeyId,
                claims.Issuer,
                DateTimeOffset.FromUnixTimeSeconds(exp));
    }

    private static ExternalTokenFailure Evaluate(Claims claims, long exp, ExternalTokenRules rules, DateTimeOffset now)
    {
        if (!string.Equals(claims.Issuer, rules.Issuer, StringComparison.Ordinal))
        {
            return ExternalTokenFailure.InvalidIssuer;
        }

        if (!claims.AudienceMatched)
        {
            return ExternalTokenFailure.InvalidAudience;
        }

        // Tick ve Int128: kesirli kayma ve "now" tam değeriyle karşılaştırılır, claim long sınırında taşmaz.
        var current = (Int128)(now.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks);
        var skew = rules.ClockSkew.Ticks;
        if (current >= ((Int128)exp * TimeSpan.TicksPerSecond) + skew)
        {
            return ExternalTokenFailure.Expired;
        }

        if (claims.NotBefore is { } nbf && current + skew < (Int128)nbf * TimeSpan.TicksPerSecond)
        {
            return ExternalTokenFailure.NotYetValid;
        }

        return claims.Subject is { Length: > 0 and <= MaxSubjectLength } ? ExternalTokenFailure.None : ExternalTokenFailure.MissingSubject;
    }

    private static bool TryReadHeader(ReadOnlySpan<char> encoded, out Header header)
    {
        header = default;
        if (!TryDecode(encoded, out var buffer, out var length))
        {
            return false;
        }

        try
        {
            return TryReadHeader(buffer.AsSpan(0, length), out header);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    // Bilinen üyeler yinelenmez (RFC 7515 §4); alg, kid ve typ dizedir. crit'in değeri okunmaz: varlığı yeter.
    private static bool TryReadHeader(ReadOnlySpan<byte> json, out Header header)
    {
        header = default;
        string? alg = null, kid = null, typ = null;
        var seen = Member.None;
        try
        {
            var reader = new Utf8JsonReader(json);
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return false;
            }

            while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
            {
                var member = HeaderMember(ref reader);
                if ((seen & member) != 0)
                {
                    return false;
                }

                seen |= member;
                var ok = member switch
                {
                    Member.Algorithm => TryReadString(ref reader, out alg),
                    Member.KeyId => TryReadString(ref reader, out kid),
                    Member.Type => TryReadString(ref reader, out typ),
                    _ => reader.TrySkip(),
                };
                if (!ok)
                {
                    return false;
                }
            }

            if (reader.TokenType != JsonTokenType.EndObject || reader.Read())
            {
                return false;
            }
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return false;
        }

        header = new Header(alg, kid, typ, (seen & Member.Critical) != 0);
        return true;
    }

    // Bilinen claim'ler yinelenmez (RFC 7519 §4); iss, sub, client_id, azp dize; aud dize ya da dize dizisi; exp ve nbf
    // tam sayıdır. Bilinmeyen claim'ler atlanır.
    private static bool TryReadClaims(ReadOnlySpan<byte> json, ExternalTokenRules rules, out Claims claims)
    {
        claims = default;
        string? iss = null, sub = null, clientId = null, azp = null;
        long? exp = null, nbf = null;
        var audience = false;
        var seen = Member.None;
        try
        {
            var reader = new Utf8JsonReader(json);
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return false;
            }

            while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
            {
                var member = ClaimMember(ref reader);
                if ((seen & member) != 0)
                {
                    return false;
                }

                seen |= member;
                var ok = member switch
                {
                    Member.Issuer => TryReadString(ref reader, out iss),
                    Member.Audience => TryReadAudience(ref reader, rules, out audience),
                    Member.ExpiresAt => TryReadInteger(ref reader, out exp),
                    Member.NotBefore => TryReadInteger(ref reader, out nbf),
                    Member.Subject => TryReadString(ref reader, out sub),
                    Member.ClientId => TryReadString(ref reader, out clientId),
                    Member.AuthorizedParty => TryReadString(ref reader, out azp),
                    _ => reader.TrySkip(),
                };
                if (!ok)
                {
                    return false;
                }
            }

            if (reader.TokenType != JsonTokenType.EndObject || reader.Read())
            {
                return false;
            }
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return false;
        }

        claims = new Claims(iss, audience, exp, nbf, sub, clientId, azp);
        return true;
    }

    // Bilinmeyen üye Member.None'dır; yinelenme denetimine girmez.
    private static Member HeaderMember(ref Utf8JsonReader reader) =>
        reader.ValueTextEquals("alg"u8) ? Member.Algorithm
        : reader.ValueTextEquals("kid"u8) ? Member.KeyId
        : reader.ValueTextEquals("typ"u8) ? Member.Type
        : reader.ValueTextEquals("crit"u8) ? Member.Critical
        : Member.None;

    private static Member ClaimMember(ref Utf8JsonReader reader) =>
        reader.ValueTextEquals("iss"u8) ? Member.Issuer
        : reader.ValueTextEquals("aud"u8) ? Member.Audience
        : reader.ValueTextEquals("exp"u8) ? Member.ExpiresAt
        : reader.ValueTextEquals("nbf"u8) ? Member.NotBefore
        : reader.ValueTextEquals("sub"u8) ? Member.Subject
        : reader.ValueTextEquals("client_id"u8) ? Member.ClientId
        : reader.ValueTextEquals("azp"u8) ? Member.AuthorizedParty
        : Member.None;

    private static bool TryReadAudience(ref Utf8JsonReader reader, ExternalTokenRules rules, out bool matched)
    {
        matched = false;
        if (!reader.Read())
        {
            return false;
        }

        if (reader.TokenType == JsonTokenType.String)
        {
            matched = rules.AllowsAudience(reader.GetString()!);
            return true;
        }

        if (reader.TokenType != JsonTokenType.StartArray)
        {
            return false;
        }

        while (reader.Read() && reader.TokenType == JsonTokenType.String)
        {
            matched |= rules.AllowsAudience(reader.GetString()!);
        }

        return reader.TokenType == JsonTokenType.EndArray;
    }

    internal static bool TryReadString(ref Utf8JsonReader reader, out string? value)
    {
        value = null;
        if (!reader.Read() || reader.TokenType != JsonTokenType.String)
        {
            return false;
        }

        value = reader.GetString();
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

    /// <summary>
    /// Dolgusuz base64url'i çözer; dolgu, boşluk ve başka alfabe bozuktur (çözücü boşluğu yok sayardı). Token parçaları ve
    /// JWK üyeleri (<see cref="ExternalKeySet"/>) aynı kuralla çözülür. Başarılıysa tampon havuzdandır ve çağıran geri verir.
    /// </summary>
    internal static bool TryDecode(ReadOnlySpan<char> encoded, out byte[] buffer, out int length)
    {
        buffer = [];
        length = 0;
        if (encoded.ContainsAnyExcept(Base64UrlChars))
        {
            return false;
        }

        buffer = ArrayPool<byte>.Shared.Rent(Base64Url.GetMaxDecodedLength(encoded.Length));
        if (Base64Url.TryDecodeFromChars(encoded, buffer, out length))
        {
            return true;
        }

        ArrayPool<byte>.Shared.Return(buffer);
        buffer = [];
        return false;
    }

    [Flags]
    private enum Member
    {
        None = 0,
        Algorithm = 1 << 0,
        KeyId = 1 << 1,
        Type = 1 << 2,
        Critical = 1 << 3,
        Issuer = 1 << 4,
        Audience = 1 << 5,
        ExpiresAt = 1 << 6,
        NotBefore = 1 << 7,
        Subject = 1 << 8,
        ClientId = 1 << 9,
        AuthorizedParty = 1 << 10,
    }

    private readonly record struct Header(string? Algorithm, string? KeyId, string? Type, bool Critical);

    private readonly record struct Claims(
        string? Issuer, bool AudienceMatched, long? ExpiresAt, long? NotBefore, string? Subject, string? ClientId, string? AuthorizedParty);
}
