using System.Buffers;
using System.IO.Pipelines;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Unicode;
using AiConvertor.Identity;
using AiConvertor.Identity.Credentials;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Primitives;
using Microsoft.Net.Http.Headers;

namespace AiConvertor.Policies.Authentication;

/// <summary>Worker kimlik uçlarındaki isteğin yöntemi: istemci kimliğinin nereden geldiği.</summary>
internal enum ClientAuthentication
{
    /// <summary>İstemci kimliği yok.</summary>
    None,

    /// <summary><c>Authorization</c> başlığı (RFC 6749 §2.3.1).</summary>
    Basic,

    /// <summary>Formdaki <c>client_id</c> ve <c>client_secret</c>.</summary>
    Form,

    /// <summary>İki yöntem birden ya da birden çok <c>Authorization</c> satırı: <c>invalid_request</c>.</summary>
    Ambiguous,
}

/// <summary>
/// Token ve introspect uçlarının ortak istek kuralları (docs/kimlik.md "Worker kimlik uçları"): sınırlı form okuma,
/// istemci kimliğinin ayrıştırılması ve doğrulanması, OAuth JSON yanıtı. Secret ve form gövdesi loga yazılmaz.
/// </summary>
internal static class TokenRequests
{
    internal const int MaxBodyBytes = 8_192;
    internal const int MaxValueCount = 16;
    internal const int MaxKeyLength = 64;
    internal const int MaxBasicCredentialsLength = 1_024;

    internal const string InvalidRequest = "invalid_request";
    internal const string InvalidClient = "invalid_client";
    internal const string UnsupportedGrantType = "unsupported_grant_type";
    internal const string InvalidScope = "invalid_scope";
    internal const string TemporarilyUnavailable = "temporarily_unavailable";

    internal const string BasicChallenge = "Basic realm=\"aiconvertor\"";
    internal const string NoStore = "no-store";
    internal const string JsonContentType = "application/json";

    private const string FormMediaType = "application/x-www-form-urlencoded";
    private const string BasicScheme = "Basic";
    private const int MaxDecodedLength = MaxBasicCredentialsLength / 4 * 3;

    // Standart, dolgulu base64; boşluk kabul edilmez (Convert boşluğu yok sayardı).
    private static readonly SearchValues<char> Base64Chars =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=");

    /// <summary>
    /// Formu okur. İçerik türü <c>application/x-www-form-urlencoded</c> değilse (parametreler serbesttir; gövde her zaman
    /// UTF-8 çözülür, RFC 6749 Ek B), gövde <see cref="MaxBodyBytes"/>'ı aşıyorsa, form sınırları aşılırsa ya da bir
    /// parametre birden çok kez geldiyse null döner.
    /// </summary>
    internal static async Task<Dictionary<string, StringValues>?> ReadFormAsync(HttpRequest request,
        CancellationToken cancellationToken)
    {
        if (!IsFormContentType(request.ContentType) || request.ContentLength > MaxBodyBytes)
        {
            return null;
        }

        // Sınırın bir bayt fazlası istenir: okuma ya sınırı aşan gövdeyle ya da gövdenin sonuyla döner.
        var reader = request.BodyReader;
        var result = await reader.ReadAtLeastAsync(MaxBodyBytes + 1, cancellationToken).ConfigureAwait(false);
        var buffer = result.Buffer;
        try
        {
            if (buffer.Length > MaxBodyBytes)
            {
                return null;
            }

            var form = await new FormPipeReader(PipeReader.Create(buffer), Encoding.UTF8)
            {
                ValueCountLimit = MaxValueCount,
                KeyLengthLimit = MaxKeyLength,
                ValueLengthLimit = MaxBodyBytes,
            }.ReadFormAsync(cancellationToken).ConfigureAwait(false);
            foreach (var value in form.Values)
            {
                if (value.Count > 1)
                {
                    return null;
                }
            }

            return form;
        }
        catch (InvalidDataException)
        {
            return null;
        }
        finally
        {
            reader.AdvanceTo(buffer.End);
        }
    }

    // ASCII dışı harfli değeri ayrıştırıcı zaten reddeder; karşılaştırma ayrıştırıcıya dayanmaz (6bT-4).
    internal static bool IsFormContentType(string? contentType) =>
        MediaTypeHeaderValue.TryParse(contentType, out var parsed) && IsFormMediaType(parsed.MediaType.AsSpan());

    /// <summary>
    /// Parametresiz medya türü <c>application/x-www-form-urlencoded</c> mi: yalnız ASCII'de büyük/küçük harf duyarsızdır
    /// (6G-1): ASCII dışı harf katlanmaz; kural <c>OrdinalIgnoreCase</c>'in katlama tablosuna bağlı kalmaz. Ayrıştırıcıdan
    /// bağımsız sınanabilsin diye ayrıdır.
    /// </summary>
    internal static bool IsFormMediaType(ReadOnlySpan<char> mediaType) => Ascii.EqualsIgnoreCase(mediaType, FormMediaType);

    /// <summary>
    /// Parametrenin değeri; yoksa null. Form okuyucusu adları büyük/küçük harf duyarsız birleştirir, OAuth parametre adları
    /// ise duyarlıdır (RFC 6749 §3.1): ad ordinal eşleşmelidir.
    /// </summary>
    internal static string? Get(Dictionary<string, StringValues> form, string name)
    {
        foreach (var (key, value) in form)
        {
            if (string.Equals(key, name, StringComparison.Ordinal))
            {
                return value.ToString();
            }
        }

        return null;
    }

    /// <summary>İstemci kimliğinin yöntemi; <c>Authorization</c> başlığı hangi şemayla gelirse gelsin başlık yöntemidir.</summary>
    internal static ClientAuthentication GetMethod(StringValues authorization, Dictionary<string, StringValues> form)
    {
        var inForm = Get(form, "client_id") is not null || Get(form, "client_secret") is not null;
        return authorization.Count switch
        {
            > 1 => ClientAuthentication.Ambiguous,
            1 => inForm ? ClientAuthentication.Ambiguous : ClientAuthentication.Basic,
            _ => inForm ? ClientAuthentication.Form : ClientAuthentication.None,
        };
    }

    /// <summary>
    /// İstemciyi dizine göre doğrular; doğrulanamazsa null. <paramref name="wellFormedClientId"/> yalnız tanılama içindir:
    /// <c>client_id</c>'nin biçimi geçerli mi.
    /// </summary>
    internal static ClientIdentity? Authenticate(IdentityIndex index, ClientAuthentication method,
        StringValues authorization, Dictionary<string, StringValues> form, out bool wellFormedClientId)
    {
        wellFormedClientId = false;
        if (method == ClientAuthentication.Basic)
        {
            return AuthenticateBasic(index, authorization.ToString(), out wellFormedClientId);
        }

        if (method != ClientAuthentication.Form || Get(form, "client_id") is not { } clientId
            || Get(form, "client_secret") is not { } secret)
        {
            return null;
        }

        wellFormedClientId = CredentialSecrets.TryParseClientId(clientId, out _);
        return index.AuthenticateClient(clientId, secret);
    }

    /// <summary>JSON yanıtı yazar: durum, <c>application/json</c>, <c>Content-Length</c> ve gövde.</summary>
    internal static Task WriteJsonAsync(HttpResponse response, int status, ReadOnlyMemory<byte> json,
        CancellationToken cancellationToken)
    {
        response.StatusCode = status;
        response.ContentType = JsonContentType;
        response.ContentLength = json.Length;
        return response.Body.WriteAsync(json, cancellationToken).AsTask();
    }

    /// <summary>OAuth hata yanıtı: <c>{"error":"&lt;kod&gt;"}</c> ve <c>Cache-Control: no-store</c>; açıklama yazılmaz.</summary>
    internal static Task WriteErrorAsync(HttpResponse response, int status, string error,
        CancellationToken cancellationToken)
    {
        var buffer = new ArrayBufferWriter<byte>(64);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("error"u8, error);
            writer.WriteEndObject();
        }

        response.Headers.CacheControl = NoStore;
        return WriteJsonAsync(response, status, buffer.WrittenMemory, cancellationToken);
    }

    // RFC 6749 §2.3.1: base64(form-urlencode(client_id) ":" form-urlencode(secret)). Şema yalnız ASCII'de büyük/küçük
    // harf duyarsızdır ("Basıc" Basic değildir).
    private static ClientIdentity? AuthenticateBasic(IdentityIndex index, ReadOnlySpan<char> value,
        out bool wellFormedClientId)
    {
        wellFormedClientId = false;
        value = value.Trim(' ');
        if (value.Length <= BasicScheme.Length || !Ascii.EqualsIgnoreCase(value[..BasicScheme.Length], BasicScheme)
            || value[BasicScheme.Length] != ' ')
        {
            return null;
        }

        var credentials = value[BasicScheme.Length..].TrimStart(' ');
        if (credentials.Length > MaxBasicCredentialsLength || credentials.ContainsAnyExcept(Base64Chars))
        {
            return null;
        }

        Span<byte> bytes = stackalloc byte[MaxDecodedLength];
        Span<char> chars = stackalloc char[MaxDecodedLength];
        try
        {
            if (!Convert.TryFromBase64Chars(credentials, bytes, out var written) || !Utf8.IsValid(bytes[..written]))
            {
                return null;
            }

            var text = chars[..Encoding.UTF8.GetChars(bytes[..written], chars)];
            var colon = text.IndexOf(':');
            if (colon < 0)
            {
                return null;
            }

            var clientId = WebUtility.UrlDecode(text[..colon].ToString());
            wellFormedClientId = CredentialSecrets.TryParseClientId(clientId, out _);
            var secret = text[(colon + 1)..];

            // Kaçışsız secret çözülmeden karşılaştırılır; böylece tampon dışında kopyası oluşmaz.
            return secret.ContainsAny('%', '+')
                ? index.AuthenticateClient(clientId, WebUtility.UrlDecode(secret.ToString()))
                : index.AuthenticateClient(clientId, secret);
        }
        finally
        {
            // Tamponlar secret'ı taşır; başarısız çözme de tampona kısmen yazmış olabilir.
            CryptographicOperations.ZeroMemory(bytes);
            chars.Clear();
        }
    }
}
