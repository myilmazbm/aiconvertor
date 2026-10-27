namespace AiConvertor.Identity.Tokens;

/// <summary>
/// Erişim token'ı doğrulamasının sonucu (docs/kimlik.md "Doğrulama ve iptal"). Geçerli token'da claim'ler doludur;
/// geçersizde yalnız <see cref="Failure"/> doludur, öteki alanlar null ya da 0'dır.
/// </summary>
/// <param name="Failure">Ret nedeni; geçerli token'da null. Yalnız tanılama içindir, istemciye tek kodla yansır.</param>
/// <param name="ClientId"><c>client_id</c> claim'i.</param>
/// <param name="ConsumerId"><c>consumer</c> claim'i.</param>
/// <param name="Subject"><c>sub</c> claim'i (<c>client_id</c>'ye eşit).</param>
/// <param name="Issuer"><c>iss</c>: dizinin <see cref="IdentityIndex.Issuer"/>'ı.</param>
/// <param name="Audience"><c>aud</c>: dizinin <see cref="IdentityIndex.Issuer"/>'ı.</param>
/// <param name="IssuedAt"><c>iat</c> (Unix saniyesi).</param>
/// <param name="ExpiresAt"><c>exp</c> (Unix saniyesi).</param>
public sealed record AccessTokenResult(
    AccessTokenFailure? Failure,
    string? ClientId,
    string? ConsumerId,
    string? Subject,
    string? Issuer,
    string? Audience,
    long IssuedAt,
    long ExpiresAt)
{
    /// <summary>Token geçerli mi.</summary>
    public bool IsValid => Failure is null;
}

/// <summary>Erişim token'ının ret nedeni (docs/kimlik.md "Doğrulama ve iptal" eşleme tablosu).</summary>
public enum AccessTokenFailure
{
    /// <summary>Token biçim dışı ya da claim'leri kurala uymuyor.</summary>
    Malformed,

    /// <summary>İmza geçersiz, imza yok, <c>kid</c> yok ya da bilinmiyor, algoritma ES256 değil.</summary>
    InvalidSignature,

    /// <summary><c>now ≥ exp + 30 sn</c>.</summary>
    Expired,

    /// <summary><c>now &lt; nbf − 30 sn</c>.</summary>
    NotYetValid,

    /// <summary><c>iss</c> ya da <c>aud</c> bu ortamın değil.</summary>
    InvalidIssuer,

    /// <summary>Başlıktaki <c>typ</c> <c>at+jwt</c> değil.</summary>
    InvalidType,

    /// <summary>İstemci dizinde yok ya da tüketicisi <c>consumer</c> claim'iyle eşleşmiyor.</summary>
    Revoked,
}
