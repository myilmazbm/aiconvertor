using System.Security.Cryptography;
using System.Text;
using AiConvertor.Api.Contracts.Common;
using AiConvertor.ControlPlane.Audit;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Hosting;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Access;

/// <summary>
/// Başlatıcının ilk yönetici adımı (depo ve anahtar denetiminden sonra). <c>user/admin</c> yoksa 24 karakterlik rastgele
/// parola üretir, önce <c>&lt;DataDirectory&gt;/initial-admin-password</c> dosyasına yazar (Unix'te 0600), sonra
/// kullanıcı belgesini ve <c>user.bootstrap</c> audit'ini aynı işlemde commit eder. Commit başarısız olursa dosya
/// silinir ve hata başlatmayı durdurur; böylece yönetici parolasız kalmaz. Parola loga yazılmaz.
/// </summary>
internal sealed partial class AdminBootstrap(
    ControlPlaneOptions options,
    IConfigStore store,
    IPasswordHasher hasher,
    TimeProvider time,
    ILogger<AdminBootstrap> logger)
{
    internal const string PasswordFileName = "initial-admin-password";
    internal const string BootstrapAction = "user.bootstrap";
    internal const int PasswordLength = 24;

    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    /// <summary>Tek kullanımlık parola dosyasının yolu.</summary>
    internal static string PasswordFilePath(ControlPlaneOptions options) =>
        Path.Combine(options.DataDirectory, PasswordFileName);

    public async Task EnsureAdminAsync(CancellationToken ct)
    {
        await using var transaction = await store.BeginAsync(StoreAccess.Write, ct);
        if (await transaction.GetDocumentAsync(DocumentKinds.User, "", UserDocument.AdminId, ct) is not null)
        {
            return;
        }

        var password = new string(RandomNumberGenerator.GetItems(Alphabet.AsSpan(), PasswordLength));
        var now = time.GetUtcNow();
        var user = new UserDocument
        {
            PasswordHash = hasher.Hash(password),
            Role = ManagementRoles.Admin,
            CreatedAt = now,
            PasswordChangedAt = now,
        };

        var path = PasswordFilePath(options);
        WritePasswordFile(path, password);
        try
        {
            if (!await transaction.TryInsertDocumentAsync(new DocumentWrite(
                    DocumentKinds.User, "", UserDocument.AdminId, DocumentKinds.CurrentVersion, user.ToJson()), ct))
            {
                throw new InvalidOperationException("The admin user document could not be inserted.");
            }

            await AuditLog.AppendAsync(transaction, null, BootstrapAction,
                DocumentKinds.User + "/" + UserDocument.AdminId, null, ct);
            await transaction.CommitAsync(ct);
        }
        catch
        {
            TryDelete(path);
            throw;
        }

        LogInitialPassword(logger, path);
    }

    private static void WritePasswordFile(string path, string password)
    {
        var stream = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            stream.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        using var file = new FileStream(path, stream);
        if (!OperatingSystem.IsWindows())
        {
            // UnixCreateMode yalnız yeni dosyaya uygulanır; önceki denemeden kalan dosyanın izni de daraltılır.
            File.SetUnixFileMode(file.SafeFileHandle, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        file.Write(Encoding.ASCII.GetBytes(password + "\n"));
        file.Flush(flushToDisk: true);
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Asıl hata başlatmayı zaten durdurur; dosya bir sonraki başlatmada üzerine yazılır.
        }
    }

    [LoggerMessage(Level = LogLevel.Warning,
        Message = "Initial admin password written to {Path}; change it with POST /v1/auth/password.")]
    private static partial void LogInitialPassword(ILogger logger, string path);
}
