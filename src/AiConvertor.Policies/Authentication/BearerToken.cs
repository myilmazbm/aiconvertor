using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Text;
using AiConvertor.Core.Errors;
using AiConvertor.Identity.Tokens;
using AiConvertor.Spi.Policies;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Policies.Authentication;

/// <summary>
/// <c>Authorization: Bearer</c> ayrıştırması (RFC 6750 §2.1) ve Bearer token'lı kimlik politikalarının (<c>jwt</c>,
/// <c>oauth2-introspection</c>) ortak ret sonuçları (docs/politikalar.md "jwt", "oauth2-introspection"). Realm sabittir.
/// </summary>
internal static class BearerToken
{
    internal const string Challenge = "Bearer realm=\"aiconvertor\"";
    internal const string InvalidTokenChallenge = Challenge + ", error=\"invalid_token\"";

    private const string Scheme = "Bearer";

    // b64token'ın "=" dışı karakterleri (RFC 6750 §2.1); ALPHA ve DIGIT yalnız ASCII'dir.
    private static readonly SearchValues<char> B64TokenChars =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/");

    /// <summary><c>Authorization</c> yok ya da şeması <c>Bearer</c> değil: 401 <c>ERR-401</c>.</summary>
    internal static PolicyOutcome Missing { get; } =
        PolicyOutcome.Reject(GatewayErrors.AuthenticationRequired, [new("WWW-Authenticate", Challenge)]);

    /// <summary>Token geçersiz: 401 <c>ERR-404</c> ve <c>error="invalid_token"</c>; neden yansımaz.</summary>
    internal static PolicyOutcome Invalid { get; } =
        PolicyOutcome.Reject(GatewayErrors.InvalidAccessToken, [new("WWW-Authenticate", InvalidTokenChallenge)]);

    /// <summary>İstekte başka bir tüketici bağlı (VE kuralı): 401 <c>ERR-402</c>.</summary>
    internal static PolicyOutcome OtherConsumer { get; } =
        PolicyOutcome.Reject(GatewayErrors.InvalidCredentials, [new("WWW-Authenticate", Challenge)]);

    /// <summary>Dış kimlik sağlayıcısı doğrulayamadı (fail-closed): 401 <c>ERR-407</c>; <c>error</c> parametresi yoktur.</summary>
    internal static PolicyOutcome Unavailable { get; } =
        PolicyOutcome.Reject(GatewayErrors.TokenNotVerified, [new("WWW-Authenticate", Challenge)]);

    /// <summary>
    /// İsteğin token'ını okur. Okunamazsa <paramref name="rejection"/> ret sonucudur: başlık yok ya da şeması
    /// <c>Bearer</c> değil → <see cref="Missing"/>; birden çok <c>Authorization</c> satırı, boş ya da
    /// <see cref="AccessTokens.MaxTokenLength"/>'i aşan token → <see cref="Invalid"/>.
    /// </summary>
    internal static bool TryRead(HttpRequest request, [NotNullWhen(true)] out string? token,
        [NotNullWhen(false)] out PolicyOutcome? rejection)
    {
        token = null;
        var values = request.Headers.Authorization;
        if (values.Count > 1)
        {
            rejection = Invalid;
            return false;
        }

        if (values.Count == 0 || !TryGetToken(values[0], out var value))
        {
            rejection = Missing;
            return false;
        }

        if (value.Length is 0 or > AccessTokens.MaxTokenLength)
        {
            rejection = Invalid;
            return false;
        }

        token = value.ToString();
        rejection = null;
        return true;
    }

    /// <summary>
    /// Token RFC 6750 §2.1 <c>b64token</c> sözdizimine uyar mı: <c>1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" )
    /// *"="</c>. Boş token uymaz. Ayırma yapmaz. Yalnız <c>oauth2-introspection</c> çağırır: uymayan token uca gitmez.
    /// </summary>
    internal static bool IsB64Token(ReadOnlySpan<char> token)
    {
        var end = token.IndexOfAnyExcept(B64TokenChars);
        return end switch
        {
            -1 => !token.IsEmpty,
            0 => false,
            _ => !token[end..].ContainsAnyExcept('='),
        };
    }

    // "Bearer" 1*SP b64token; şema yalnız ASCII'de büyük/küçük harf duyarsızdır (6bG2-3): ASCII dışı harf katlanmaz; kural
    // OrdinalIgnoreCase'in katlama tablosuna bağlı kalmaz.
    private static bool TryGetToken(ReadOnlySpan<char> value, out ReadOnlySpan<char> token)
    {
        token = default;
        value = value.Trim(' ');
        if (value.Length < Scheme.Length
            || !Ascii.EqualsIgnoreCase(value[..Scheme.Length], Scheme)
            || (value.Length > Scheme.Length && value[Scheme.Length] != ' '))
        {
            return false;
        }

        token = value[Scheme.Length..].TrimStart(' ');
        return true;
    }
}
