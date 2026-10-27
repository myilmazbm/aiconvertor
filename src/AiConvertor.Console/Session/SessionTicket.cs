using System.Buffers;
using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;

namespace AiConvertor.Console.Session;

/// <summary>
/// Konsol oturumunun bileti (T-M8-07 Tasarım 3; K-037 (c)): giriş yanıtının token'ı, token kimliği, kullanıcı, rol ve
/// bitiş anı. Çerezde Data Protection korumalı JSON'dur: <c>{token, token_id, user, role, expires_at}</c>.
/// </summary>
/// <remarks>Token loga ve hata mesajına yazılmaz: <see cref="ToString"/> token'ı içermez.</remarks>
internal sealed class SessionTicket
{
    /// <summary>Çerez değerinin üst sınırı: tarayıcıların çerez sınırı (4 096 bayt).</summary>
    internal const int MaxProtectedLength = 4_096;

    /// <exception cref="ArgumentException">Bir metin alanı null ya da boş.</exception>
    internal SessionTicket(string token, string tokenId, string user, string role, DateTimeOffset expiresAt)
    {
        ArgumentException.ThrowIfNullOrEmpty(token);
        ArgumentException.ThrowIfNullOrEmpty(tokenId);
        ArgumentException.ThrowIfNullOrEmpty(user);
        ArgumentException.ThrowIfNullOrEmpty(role);
        Token = token;
        TokenId = tokenId;
        User = user;
        Role = role;
        ExpiresAt = expiresAt;
    }

    /// <summary>Oturum token'ı (Bearer); yalnız <c>/v1</c> isteğinin <c>Authorization</c> başlığına yazılır.</summary>
    internal string Token { get; }

    /// <summary>Token belgesinin kimliği.</summary>
    internal string TokenId { get; }

    /// <summary>Giriş yapan kullanıcı.</summary>
    internal string User { get; }

    /// <summary>Token'ın rolü.</summary>
    internal string Role { get; }

    /// <summary>Token'ın bitiş anı; bu andan sonra bilet oturumsuzdur.</summary>
    internal DateTimeOffset ExpiresAt { get; }

    /// <summary>Bileti korur: çerez değeri, korunmuş baytların dolgusuz base64url metnidir.</summary>
    internal string Protect(IDataProtector protector)
    {
        ArgumentNullException.ThrowIfNull(protector);
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("token", Token);
            writer.WriteString("token_id", TokenId);
            writer.WriteString("user", User);
            writer.WriteString("role", Role);
            writer.WriteString("expires_at", ExpiresAt);
            writer.WriteEndObject();
        }

        var plain = buffer.WrittenSpan.ToArray();
        try
        {
            return Base64Url.EncodeToString(protector.Protect(plain));
        }
        finally
        {
            // Düz metin token'ı taşır; dizi korunduktan sonra bellekte kalmaz.
            CryptographicOperations.ZeroMemory(plain);
            buffer.Clear();
        }
    }

    /// <summary>
    /// Çerez değerini çözer. Null, boş, çok uzun, base64url olmayan, korumayı geçemeyen (değiştirilmiş ya da başka anahtar
    /// halkasının), JSON'u bozuk ya da alanı eksik değer null'dır; <paramref name="now"/> bitiş anına eşit ya da sonraysa
    /// da null'dır.
    /// </summary>
    internal static SessionTicket? Unprotect(string? value, IDataProtector protector, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(protector);
        if (string.IsNullOrEmpty(value) || value.Length > MaxProtectedLength)
        {
            return null;
        }

        try
        {
            var ticket = Parse(protector.Unprotect(Base64Url.DecodeFromChars(value)));
            return ticket is not null && ticket.ExpiresAt > now ? ticket : null;
        }
        catch (Exception exception) when (exception is FormatException or CryptographicException or JsonException)
        {
            return null;
        }
    }

    /// <summary>Token'sız özet.</summary>
    public override string ToString() => string.Create(CultureInfo.InvariantCulture,
        $"SessionTicket {{ TokenId = {TokenId}, User = {User}, Role = {Role}, ExpiresAt = {ExpiresAt:O} }}");

    // Korunmuş bilet yalnız bu sürecin yazdığı biçimdir; bilinmeyen, yinelenen ya da metin olmayan alan bileti geçersiz yapar.
    private static SessionTicket? Parse(byte[] payload)
    {
        try
        {
            using var document = JsonDocument.Parse(payload);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            var fields = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (var property in root.EnumerateObject())
            {
                if (property.Value.ValueKind != JsonValueKind.String || !fields.TryAdd(property.Name, property.Value))
                {
                    return null;
                }
            }

            return fields.Count == 5
                && Text(fields, "token") is { } token
                && Text(fields, "token_id") is { } tokenId
                && Text(fields, "user") is { } user
                && Text(fields, "role") is { } role
                && fields.TryGetValue("expires_at", out var expires) && expires.TryGetDateTimeOffset(out var expiresAt)
                    ? new SessionTicket(token, tokenId, user, role, expiresAt)
                    : null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    private static string? Text(Dictionary<string, JsonElement> fields, string name) =>
        fields.TryGetValue(name, out var value) && value.GetString() is { Length: > 0 } text ? text : null;
}
