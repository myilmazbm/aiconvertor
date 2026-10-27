using System.Diagnostics;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Security;
using AiConvertor.Core.Sync;
using AiConvertor.Host.Hosting;
using AiConvertor.Identity.Credentials;

namespace AiConvertor.Host;

/// <summary>
/// Kimlik bilgisi üretim komutu (6cM2-5): <c>aiconvertor credentials new --type api-key|basic|proxy-key</c>. Bağımsız
/// gateway'in işletmecisi API anahtarını, Basic parolasını ve proxy key'i ürünün biçim koduyla üretir (Identity
/// <see cref="CredentialSecrets"/>, Core <see cref="CredentialFormats"/>; docs/kimlik.md "Kimlik bilgisi biçimleri",
/// "Secret özeti"). stdout'a tam iki satır yazılır, satır sonu LF'dir: 1. satır secret, 2. satır kimlik kümesine ya da
/// snapshot'a konacak kanonik tek satır JSON parçasıdır.
/// </summary>
/// <remarks>
/// Komut yapılandırma ve ortam okumaz, barındırma denetimlerini çalıştırmaz, uygulama kurmaz, log yazmaz, dosya ve dizin
/// oluşturmaz: bozuk yapılandırmalı bir kurulumda da çalışır. Secret yalnız stdout'a yazılır ve bir alanda tutulmaz.
/// Argümanlar ordinal karşılaştırılır (büyük/küçük harf duyarlı). Hatalı argümanda stdout boş kalır, stderr'e ileti ve
/// kullanım satırı yazılır ve sonuç 2'dir; stdout'a yazılamazsa 1'dir.
/// </remarks>
internal static class CredentialsCommand
{
    internal const string Command = "credentials";
    internal const string NewVerb = "new";
    internal const string TypeOption = "--type";
    internal const string ApiKeyType = "api-key";
    internal const string BasicType = "basic";

    // Tür adı proxy key politikasınınkidir; adın tek tanımı Core'dadır (T-M8-01 KK-7).
    internal const string ProxyKeyType = ProxyKeySettings.PolicyType;

    internal const string UnknownTypeMessage = "Unknown credential type.";
    internal const string MissingTypeValueMessage = "The --type option requires a value.";
    internal const string DuplicateTypeMessage = "The --type option must be given once.";
    internal const string UnexpectedArgumentMessage = "Unexpected argument.";
    internal const string UnknownCommandMessage = "Unknown credentials command.";
    internal const string UsageLine = "Usage: aiconvertor credentials new --type api-key|basic|proxy-key";

    /// <summary>stdout yazım hatasının stderr iletisinin başı; ardından istisnanın türü gelir, mesajı yazılmaz.</summary>
    internal const string WriteFailedMessage = "The credential could not be written to standard output";

    private const string TypeAssignment = TypeOption + "=";

    // Satır sonu her platformda LF'dir: çıktı betiklerde satır satır okunur ve Windows'ta CR secret'a karışırdı.
    private const string LineEnd = "\n";

    /// <summary>
    /// İlk argüman <see cref="Command"/> değilse null döner; çağıran sıradaki yolu (uygulama) dener. Aksi halde komutu
    /// çalıştırır ve çıkış kodunu döner: 0 başarı, 2 argüman hatası, 1 stdout yazım hatası.
    /// </summary>
    internal static async Task<int?> TryRunAsync(IReadOnlyList<string> args, TextWriter output, TextWriter error)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);

        // Null argüman dizisinin hatası kurulum yolundadır (çıkış kodu 1); burada değerlendirilmez.
        if (args is not { Count: > 0 } || !string.Equals(args[0], Command, StringComparison.Ordinal))
        {
            return null;
        }

        if (Parse(args, out var type) is { } failure)
        {
            await error.WriteAsync(string.Concat(failure, LineEnd, UsageLine, LineEnd));
            return ProgramRunner.ConfigurationError;
        }

        var text = Generate(type);
        try
        {
            await output.WriteAsync(text);
            await output.FlushAsync();
        }
        catch (Exception ex)
        {
            // İstisnanın mesajı yazılmaz: sarmalanmış bir yazıcının mesajı yazılan metni taşıyabilir.
            await error.WriteAsync(string.Concat(WriteFailedMessage, " (", ex.GetType().FullName, ").", LineEnd));
            return ProgramRunner.Failure;
        }

        return ProgramRunner.Success;
    }

    // İlk hatanın iletisini döner; hata yoksa null ve tür. Yapısal hatalar (fazla argüman, değersiz ya da tekrarlanan
    // --type) türün denetiminden önce, soldan sağa bildirilir.
    private static string? Parse(IReadOnlyList<string> args, out string type)
    {
        type = string.Empty;
        if (args.Count < 2 || !string.Equals(args[1], NewVerb, StringComparison.Ordinal))
        {
            return UnknownCommandMessage;
        }

        string? value = null;
        for (var i = 2; i < args.Count; i++)
        {
            string current;
            if (string.Equals(args[i], TypeOption, StringComparison.Ordinal))
            {
                // --role kuralı: sondaki ya da ardından "-" ile başlayan argüman gelen seçenek değersizdir.
                current = i + 1 < args.Count && !args[i + 1].StartsWith('-') ? args[++i] : string.Empty;
            }
            else if (args[i].StartsWith(TypeAssignment, StringComparison.Ordinal))
            {
                current = args[i][TypeAssignment.Length..];
            }
            else
            {
                return UnexpectedArgumentMessage;
            }

            if (value is not null)
            {
                return DuplicateTypeMessage;
            }

            if (current.Length == 0)
            {
                return MissingTypeValueMessage;
            }

            value = current;
        }

        if (value is null)
        {
            return MissingTypeValueMessage;
        }

        if (value is not (ApiKeyType or BasicType or ProxyKeyType))
        {
            return UnknownTypeMessage;
        }

        type = value;
        return null;
    }

    private static string Generate(string type)
    {
        var id = CredentialSecrets.NewCredentialId();
        var secret = CredentialSecrets.NewSecret();
        return type switch
        {
            ApiKeyType => ApiKey(id, CredentialSecrets.FormatApiKey(id, secret)),
            BasicType => Lines(secret, Credential(id, IdentitySetRules.BasicCredential, CredentialSecrets.Hash(secret))),
            ProxyKeyType => ProxyKey(CredentialFormats.ProxyKeyClientIdPrefix + id, secret),
            _ => throw new UnreachableException(),
        };
    }

    // API anahtarında özet anahtarın tam metninindir (docs/kimlik.md "Secret özeti").
    private static string ApiKey(string id, string key) =>
        Lines(key, Credential(id, IdentitySetRules.ApiKeyCredential, CredentialSecrets.Hash(key)));

    // 1. satır istemcinin Basic kimlik çiftidir (client_id:secret); snapshot nesnesi yalnız özeti taşır.
    private static string ProxyKey(string clientId, string secret) =>
        Lines(clientId + ":" + secret, string.Concat("{\"client_id\":\"", clientId, "\",\"secret_hash\":\"",
            CredentialSecrets.Hash(secret), "\"}"));

    // JSON değerleri yalnız [0-9A-Za-z_:-] karakterlerini taşır: kaçış gerekmez ve parça kimlik kümesinin kanonik
    // yazımıyla (docs/kimlik.md "Kanonik yazım"; alan sırası id, type, hash) aynıdır.
    private static string Credential(string id, string type, string hash) =>
        string.Concat("{\"id\":\"", id, "\",\"type\":\"", type, "\",\"hash\":\"", hash, "\"}");

    private static string Lines(string secretLine, string fragmentLine) =>
        string.Concat(secretLine, LineEnd, fragmentLine, LineEnd);
}
