using System.Data.Common;
using System.Runtime.Versioning;
using System.Text.Json;
using AiConvertor.ControlPlane.Access;
using AiConvertor.ControlPlane.Deployment;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Security;
using AiConvertor.Core.Security;
using AiConvertor.Storage;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Hosting;

/// <summary>
/// Kontrol düzleminin başlatıcısı (fail-closed): parola ayarı ve politika fabrikası kaydı denetimi, veri dizini, master
/// key kararı, depo göçü, anahtar denetimi, iç CA, sayaç bölümü anahtarı ve ilk yönetici. İş
/// <see cref="StartingAsync"/>'tedir; böylece Kestrel dinlemeye başlamadan biter.
/// Hata <see cref="ControlPlaneConfigurationException"/> olarak başlatmayı durdurur; mesaj nedeni anar, anahtar baytını
/// ya da dosya içeriğini içermez.
/// </summary>
internal sealed partial class ControlPlaneInitializer(
    ControlPlaneOptions options,
    PasswordHashingOptions hashing,
    ControlPlanePolicyRegistry policies,
    IConfigStore store,
    SecretProtector protector,
    InternalCa internalCa,
    CounterPartitionKey partitionKey,
    AdminBootstrap bootstrap,
    ILogger<ControlPlaneInitializer> logger) : IHostedLifecycleService
{
    internal const string ConfiguredKeyMissingMessage =
        "The configured master key file (ControlPlane:MasterKeyFile) is missing.";

    internal const string KeyMissingMessage = "master.key is missing; the configuration database cannot be decrypted.";
    internal const string KeyMismatchMessage = "master.key does not match the configuration database.";

    private const UnixFileMode DirectoryMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;

    public async Task StartingAsync(CancellationToken cancellationToken)
    {
        // Geçersiz ayarla ya da hatalı fabrika kaydıyla veri dizininde hiçbir dosya oluşmasın diye ilk adımlardır.
        hashing.Validate();
        policies.Initialize();
        try
        {
            CreateDataDirectory();
            if (!OperatingSystem.IsWindows())
            {
                WarnIfDataDirectoryAccessible();
            }

            var key = LoadOrCreateMasterKey();
            try
            {
                protector.Initialize(key);
            }
            catch
            {
                key.Dispose();
                throw;
            }

            await store.InitializeAsync(cancellationToken);
            await VerifyKeyAsync(cancellationToken);

            // Anahtar denetiminden sonra: CA'nın özel anahtarı doğrulanmış master key'le çözülür. İç dinleyici CA'yı
            // Kestrel dinlemeye başlamadan hazır bulur.
            await internalCa.InitializeAsync(cancellationToken);

            // Sayaç uçları ve birleştirici özeti bu anahtarla hesaplar; yüklenemezse başlatma sabit mesajla durur (K-027).
            await partitionKey.InitializeAsync(cancellationToken);
            await bootstrap.EnsureAdminAsync(cancellationToken);
        }
        catch (MasterKeyException ex)
        {
            // Mesaj yalnız nedeni ve yolu içerir (docs/anahtar-yonetimi.md).
            throw new ControlPlaneConfigurationException(ex.Message, ex);
        }
        catch (StoreSchemaException ex)
        {
            throw new ControlPlaneConfigurationException(ex.Message, ex);
        }
        catch (DbException ex)
        {
            throw new ControlPlaneConfigurationException("The configuration database could not be opened.", ex);
        }
        catch (StorePermissionException ex)
        {
            // IOException dalından önce: mesaj izni uygulanamayan dosyanın yolunu anar; "erişilemedi" yanıltıcı olurdu.
            throw new ControlPlaneConfigurationException(ex.Message, ex);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new ControlPlaneConfigurationException(
                "The control plane data directory (ControlPlane:DataDirectory) could not be accessed.", ex);
        }
    }

    public Task StartAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task StartedAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task StoppingAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public Task StoppedAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    private void CreateDataDirectory()
    {
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(options.DataDirectory);
        }
        else
        {
            // Mod yalnız yeni oluşturulan dizine uygulanır; var olan dizinin izinleri işletmecinindir.
            Directory.CreateDirectory(options.DataDirectory, DirectoryMode);
        }
    }

    // Dizinin modu değiştirilmez (işletmecinindir); master key ve veritabanı dosyaları kendileri 0600'dür. Okuma hatası
    // çağıranın IOException/UnauthorizedAccessException dalına düşer.
    [UnsupportedOSPlatform("windows")]
    private void WarnIfDataDirectoryAccessible()
    {
        if (OwnerOnlyFile.HasGroupOrOtherAccess(File.GetUnixFileMode(options.DataDirectory)))
        {
            LogDataDirectoryAccessible(logger, options.DataDirectory);
        }
    }

    private MasterKey LoadOrCreateMasterKey()
    {
        // Açıkça verilen anahtar hiçbir zaman üretilmez: yanlış yazılmış bir yol yeni ve boş bir kurulum açmasın.
        if (options.MasterKeyConfigured)
        {
            if (!File.Exists(options.MasterKeyPath))
            {
                throw new ControlPlaneConfigurationException(ConfiguredKeyMissingMessage);
            }

            return MasterKeyFile.Load(options.MasterKeyPath);
        }

        if (File.Exists(options.MasterKeyPath))
        {
            return MasterKeyFile.Load(options.MasterKeyPath);
        }

        // Veritabanı varken yeni anahtar üretmek, eski secret'ları çözülemez kılar ve anahtar denetimini geçemezdi.
        if (File.Exists(options.DatabasePath))
        {
            throw new ControlPlaneConfigurationException(KeyMissingMessage);
        }

        var key = MasterKeyFile.Create(options.MasterKeyPath);
        LogMasterKeyCreated(logger, options.MasterKeyPath, key.KeyId);
        return key;
    }

    private async Task VerifyKeyAsync(CancellationToken ct)
    {
        await using var transaction = await store.BeginAsync(StoreAccess.Write, ct);
        var document = await transaction.GetDocumentAsync(DocumentKinds.System, "", KeyCheckDocument.Id, ct);
        if (document is null)
        {
            var value = protector.Protect(KeyCheckDocument.Plaintext, KeyCheckDocument.AssociatedData);
            var json = JsonSerializer.Serialize(
                new KeyCheckDocument { Value = value }, ControlPlaneJsonContext.Default.KeyCheckDocument);
            await transaction.TryInsertDocumentAsync(
                new DocumentWrite(DocumentKinds.System, "", KeyCheckDocument.Id, DocumentKinds.CurrentVersion, json), ct);
            await transaction.CommitAsync(ct);
            return;
        }

        if (document.SchemaVersion != DocumentKinds.CurrentVersion)
        {
            throw new ControlPlaneConfigurationException("The key-check document has an unsupported schema version.");
        }

        string plaintext;
        try
        {
            var check = JsonSerializer.Deserialize(document.Json, ControlPlaneJsonContext.Default.KeyCheckDocument)
                ?? throw new JsonException();
            plaintext = protector.Unprotect(check.Value, KeyCheckDocument.AssociatedData);
        }
        catch (JsonException ex)
        {
            throw new ControlPlaneConfigurationException("The key-check document is not valid.", ex);
        }
        catch (EnvelopeDecryptionException ex)
        {
            throw new ControlPlaneConfigurationException(KeyMismatchMessage, ex);
        }

        // Düz metin sabit ve gizli değildir; zarfın bütünlüğü AES-GCM etiketiyle zaten doğrulandı.
        if (!string.Equals(plaintext, KeyCheckDocument.Plaintext, StringComparison.Ordinal))
        {
            throw new ControlPlaneConfigurationException(KeyMismatchMessage);
        }
    }

    [LoggerMessage(Level = LogLevel.Warning,
        Message = "Created a new master key {KeyId} at {Path}; back it up separately from the data directory.")]
    private static partial void LogMasterKeyCreated(ILogger logger, string path, string keyId);

    [LoggerMessage(EventId = 1, Level = LogLevel.Warning,
        Message = "The control plane data directory {Path} is accessible by group or others; restrict it to 0700.")]
    private static partial void LogDataDirectoryAccessible(ILogger logger, string path);
}
