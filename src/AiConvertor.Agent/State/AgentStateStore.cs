using System.Security.Cryptography;
using System.Text.Json;
using AiConvertor.Core.Security;
using AiConvertor.Core.Sync;

namespace AiConvertor.Agent.State;

/// <summary>
/// Agent'ın veri dizini (docs/senkron-protokolu.md "Ajan: yapılandırma ve yerel durum"): <c>agent.key</c> (Worker'a
/// özel master key), <c>identity.bin</c>, <c>snapshot.bin</c> ve (kimlik portu verildiyse) <c>identity-set.bin</c>.
/// Dosyalar <c>agent.key</c> ile zarf şifrelidir; associated data dosyanın rolüdür, yer değiştirilen dosya çözülmez. Yazım atomiktir (<c>.tmp</c> + taşıma; Linux'ta
/// ardından üst dizin fsync edilir).
/// </summary>
/// <remarks>
/// Dizin ve anahtar yalnız ilk yazımda ya da kayıttan önceki <see cref="EnsureWritable"/>'da oluşturulur;
/// <see cref="Load"/> diske yazmaz (artık <c>.tmp</c> silme dışında).
/// Unix'te dizin 0700, dosyalar 0600 ile oluşturulur; izin yalnız oluştururken verilir.
/// </remarks>
internal sealed class AgentStateStore : IDisposable
{
    internal const string KeyFileName = "agent.key";
    internal const string IdentityFileName = "identity.bin";
    internal const string SnapshotFileName = "snapshot.bin";
    internal const string IdentitySetFileName = "identity-set.bin";
    internal const string TempSuffix = ".tmp";

    /// <summary>Şifreli <c>identity.bin</c>'in en büyük boyutu (64 KiB).</summary>
    internal const int MaxIdentityFileBytes = 64 * 1024;

    /// <summary>Şifreli <c>snapshot.bin</c>'in en büyük boyutu: sıkıştırılmış snapshot sınırı + 4 KiB zarf payı.</summary>
    internal const long MaxSnapshotFileBytes = SyncProtocol.MaxCompressedSnapshotBytes + 4096;

    /// <summary>
    /// Şifreli <c>identity-set.bin</c>'in en büyük boyutu: sıkıştırılmış kimlik kümesi sınırı + 4 KiB başlık ve zarf payı.
    /// </summary>
    internal const long MaxIdentitySetFileBytes = SyncProtocol.MaxCompressedIdentitySetBytes + 4096;

    internal const string ReasonKeyMissing = "agent_key_missing";
    internal const string ReasonIdentity = "identity";
    internal const string ReasonSnapshot = "snapshot";
    internal const string ReasonSnapshotMismatch = "snapshot_mismatch";
    internal const string ReasonIdentitySet = "identity_set";
    internal const string ReasonIdentitySetMismatch = "identity_set_mismatch";

    private const UnixFileMode DirectoryMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode OwnerReadWrite = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    private readonly Lock _lock = new();
    private MasterKey? _key;
    private EnvelopeEncryptor? _encryptor;
    private bool _disposed;

    internal AgentStateStore(string dataDirectory)
    {
        ArgumentException.ThrowIfNullOrEmpty(dataDirectory);
        DataDirectory = dataDirectory;
    }

    internal static ReadOnlySpan<byte> IdentityAad => "agent/identity"u8;

    internal static ReadOnlySpan<byte> SnapshotAad => "agent/snapshot"u8;

    internal static ReadOnlySpan<byte> IdentitySetAad => "agent/identity-set"u8;

    internal string DataDirectory { get; }

    internal string KeyPath => Path.Combine(DataDirectory, KeyFileName);

    internal string IdentityPath => Path.Combine(DataDirectory, IdentityFileName);

    internal string SnapshotPath => Path.Combine(DataDirectory, SnapshotFileName);

    internal string IdentitySetPath => Path.Combine(DataDirectory, IdentitySetFileName);

    /// <summary>
    /// Taşımadan sonra üst dizini kalıcılaştıran adım (iç kanca; testler hatayı enjekte eder): Linux'ta
    /// <see cref="DirectorySync.Fsync"/>, başka sistemlerde boş. Hatası (<see cref="IOException"/>) yazımın çağıranına
    /// gider; o anda dosya yeni içeriktedir ve geçici dosya kalmamıştır.
    /// </summary>
    internal Action<string> SyncDirectory { get; set; } = SyncDirectoryOnLinux;

    /// <summary>
    /// Yerel durumu okur: artık <c>.tmp</c> dosyalarını siler, sonra kimliği ve sıkıştırılmış snapshot'ı çözer.
    /// Okunamayan dosya yerinde kalır ve nedeni <see cref="AgentLocalState.Unreadable"/>'a eklenir; G/Ç, çözme ve
    /// ayrıştırma hataları istisna olarak dışarı çıkmaz.
    /// </summary>
    /// <param name="includeIdentitySet">
    /// <c>identity-set.bin</c> de okunur (kimlik portu verildi). false ise dosyaya ve artığına hiç dokunulmaz.
    /// </param>
    internal AgentLocalState Load(bool includeIdentitySet = false)
    {
        lock (_lock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!Directory.Exists(DataDirectory))
            {
                return AgentLocalState.Empty;
            }

            // Yarıda kalmış yazımın artığı; asıl dosya taşımadan önceki hâliyle durur.
            DeleteLeftover(IdentityPath + TempSuffix);
            DeleteLeftover(SnapshotPath + TempSuffix);
            if (includeIdentitySet)
            {
                DeleteLeftover(IdentitySetPath + TempSuffix);
            }

            var identityExists = File.Exists(IdentityPath);
            var snapshotExists = File.Exists(SnapshotPath);
            var identitySetExists = includeIdentitySet && File.Exists(IdentitySetPath);
            if (!identityExists && !snapshotExists && !identitySetExists)
            {
                return AgentLocalState.Empty;
            }

            if (!File.Exists(KeyPath))
            {
                // Yeni anahtar burada üretilmez: var olan dosyalar onunla hiçbir zaman çözülemezdi. Dosyalar yerinde
                // kalır; ilk başarılı yazım anahtarı üretir ve dosyanın üzerine yazar.
                return new AgentLocalState(null, null, [ReasonKeyMissing]);
            }

            // Anahtar dosyası bozuksa ya da Unix'te izinleri gevşekse (MasterKeyException) dosyalar çözülemez; her biri
            // kendi nedeniyle okunamaz sayılır. Yazım anahtarı yeniden yükler ve aynı hatayla durur (fail-closed).
            var encryptor = TryLoadEncryptor();
            var unreadable = new List<string>(3);
            var identity = identityExists && encryptor is not null ? ReadIdentity(encryptor) : null;
            if (identityExists && identity is null)
            {
                unreadable.Add(ReasonIdentity);
            }

            var snapshot = snapshotExists && encryptor is not null
                ? ReadEncrypted(SnapshotPath, MaxSnapshotFileBytes, SnapshotAad, encryptor)
                : null;
            if (snapshotExists && snapshot is null)
            {
                unreadable.Add(ReasonSnapshot);
            }

            IdentitySetFile? identitySet = null;
            if (identitySetExists
                && (encryptor is null
                    || ReadEncrypted(IdentitySetPath, MaxIdentitySetFileBytes, IdentitySetAad, encryptor) is not { } content
                    || !IdentitySetFile.TryDecode(content, out identitySet)))
            {
                unreadable.Add(ReasonIdentitySet);
            }

            return new AgentLocalState(identity, snapshot, unreadable, identitySet);
        }
    }

    /// <summary>
    /// Yazılabilirlik ön denetimi (kayıt token'ı tüketilmeden önce): dizini oluşturur, <c>agent.key</c>'i hazırlar ve
    /// <c>identity.bin.tmp</c>'ye bir bayt yazıp siler. Anahtar varsa yüklenir; yoksa yalnız <c>identity.bin</c>,
    /// <c>snapshot.bin</c> ve <c>identity-set.bin</c>'in hiçbiri yokken oluşturulur. Biri varken anahtar ilk başarılı
    /// yazıma kalır: aksi hâlde
    /// <see cref="Load"/>'ın <c>agent_key_missing</c> nedeni kaybolur ve yedekten geri yüklenen anahtar kullanılamazdı.
    /// </summary>
    /// <exception cref="MasterKeyException">Var olan <c>agent.key</c> okunamadı ya da anahtar oluşturulamadı.</exception>
    /// <exception cref="IOException">Dizin oluşturulamadı ya da deneme dosyası yazılamadı.</exception>
    /// <exception cref="UnauthorizedAccessException">Dizine ya da dosyaya erişim reddedildi.</exception>
    internal void EnsureWritable()
    {
        lock (_lock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            CreateDirectory();
            if (File.Exists(KeyPath)
                || !(File.Exists(IdentityPath) || File.Exists(SnapshotPath) || File.Exists(IdentitySetPath)))
            {
                _ = Encryptor();
            }

            // Kimliğin atomik yazımıyla aynı dosya ve seçenekler: burada geçen yazım, kayıttan sonra da geçer.
            var probe = IdentityPath + TempSuffix;
            try
            {
                using var stream = new FileStream(probe, TempFileOptions());
                stream.WriteByte(0);
                stream.Flush(flushToDisk: true);
            }
            finally
            {
                DeleteLeftover(probe);
            }
        }
    }

    /// <summary>
    /// Kimliği <c>format_version</c> <see cref="AgentIdentity.FormatVersion"/> ile şifreler ve <c>identity.bin</c>'e atomik
    /// yazar; gerekiyorsa dizini ve anahtarı oluşturur.
    /// </summary>
    /// <exception cref="MasterKeyException">Var olan <c>agent.key</c> okunamadı ya da anahtar oluşturulamadı.</exception>
    /// <exception cref="IOException">Dosya yazılamadı.</exception>
    /// <exception cref="UnauthorizedAccessException">Dizine ya da dosyaya erişim reddedildi.</exception>
    internal void WriteIdentity(AgentIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        var json = JsonSerializer.SerializeToUtf8Bytes(identity.ToDocument(), AgentJsonContext.Default.AgentIdentityDocument);
        try
        {
            lock (_lock)
            {
                var envelope = Encryptor().Encrypt(json, IdentityAad);
                if (envelope.Length > MaxIdentityFileBytes)
                {
                    throw new ArgumentException("The identity exceeds the identity file size limit.", nameof(identity));
                }

                WriteAtomic(IdentityPath, envelope);
            }
        }
        finally
        {
            // Düz metin özel anahtarın base64 yazımını taşır.
            CryptographicOperations.ZeroMemory(json);
        }
    }

    /// <summary>
    /// Sıkıştırılmış snapshot'ı (CP'den gelen gzip baytları) şifreler ve <c>snapshot.bin</c>'e atomik yazar.
    /// </summary>
    /// <exception cref="ArgumentException">Girdi <see cref="SyncProtocol.MaxCompressedSnapshotBytes"/>'tan büyük.</exception>
    /// <exception cref="MasterKeyException">Var olan <c>agent.key</c> okunamadı ya da anahtar oluşturulamadı.</exception>
    /// <exception cref="IOException">Dosya yazılamadı.</exception>
    /// <exception cref="UnauthorizedAccessException">Dizine ya da dosyaya erişim reddedildi.</exception>
    internal void WriteSnapshot(ReadOnlySpan<byte> compressedSnapshot)
    {
        if (compressedSnapshot.Length > SyncProtocol.MaxCompressedSnapshotBytes)
        {
            throw new ArgumentException(
                "The snapshot exceeds the compressed snapshot size limit.", nameof(compressedSnapshot));
        }

        lock (_lock)
        {
            WriteAtomic(SnapshotPath, Encryptor().Encrypt(compressedSnapshot, SnapshotAad));
        }
    }

    /// <summary>
    /// Kimlik kümesini iç biçimiyle (<see cref="IdentitySetFile"/>) şifreler ve <c>identity-set.bin</c>'e atomik yazar;
    /// gerekiyorsa dizini ve anahtarı oluşturur.
    /// </summary>
    /// <exception cref="ArgumentException">Küme dosya biçimine uymuyor (ortam adı, nesil ya da gzip uzunluğu).</exception>
    /// <exception cref="MasterKeyException">Var olan <c>agent.key</c> okunamadı ya da anahtar oluşturulamadı.</exception>
    /// <exception cref="IOException">Dosya yazılamadı.</exception>
    /// <exception cref="UnauthorizedAccessException">Dizine ya da dosyaya erişim reddedildi.</exception>
    internal void WriteIdentitySet(IdentitySetFile identitySet)
    {
        var content = IdentitySetFile.Encode(identitySet);
        try
        {
            lock (_lock)
            {
                WriteAtomic(IdentitySetPath, Encryptor().Encrypt(content, IdentitySetAad));
            }
        }
        finally
        {
            // Düz metin, etkin özel anahtarı (gzip'li) taşır.
            CryptographicOperations.ZeroMemory(content);
        }
    }

    /// <summary>
    /// <c>identity-set.bin</c>'i siler (yeniden kayıt, MR-4): eski kimliğin kümesi yeni kimlikle çalışmaz. Dosya ya da
    /// dizin yoksa bir şey yapmaz.
    /// </summary>
    /// <exception cref="IOException">Dosya silinemedi.</exception>
    /// <exception cref="UnauthorizedAccessException">Erişim reddedildi.</exception>
    internal void DeleteIdentitySet() => Delete(IdentitySetPath);

    /// <summary>
    /// <c>snapshot.bin</c>'i siler (yeniden kayıt, MR-4): eski kimliğin snapshot'ı yeni kimlikle çalışmaz. Dosya ya da
    /// dizin yoksa bir şey yapmaz.
    /// </summary>
    /// <exception cref="IOException">Dosya silinemedi.</exception>
    /// <exception cref="UnauthorizedAccessException">Erişim reddedildi.</exception>
    internal void DeleteSnapshot() => Delete(SnapshotPath);

    /// <summary>
    /// İptal işareti: kimliği <c>revoked_at</c> ile yeniden yazar ve işaretli kopyayı döndürür. Sonraki açılışta kimlik
    /// geçerli sayılmaz.
    /// </summary>
    /// <exception cref="MasterKeyException">Var olan <c>agent.key</c> okunamadı.</exception>
    /// <exception cref="IOException">Dosya yazılamadı.</exception>
    /// <exception cref="UnauthorizedAccessException">Dizine ya da dosyaya erişim reddedildi.</exception>
    internal AgentIdentity MarkRevoked(AgentIdentity identity, DateTimeOffset revokedAt)
    {
        ArgumentNullException.ThrowIfNull(identity);
        var revoked = identity.WithRevokedAt(revokedAt);
        WriteIdentity(revoked);
        return revoked;
    }

    public void Dispose()
    {
        lock (_lock)
        {
            _key?.Dispose();
            _key = null;
            _encryptor = null;
            _disposed = true;
        }
    }

    private void Delete(string path)
    {
        lock (_lock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            try
            {
                File.Delete(path);
            }
            catch (DirectoryNotFoundException)
            {
                // Dizin hiç oluşmamış: silinecek dosya da yoktur.
            }
        }
    }

    // Kilit altında çağrılır; yalnız var olan anahtarı yükler, hiçbir şey oluşturmaz.
    private EnvelopeEncryptor? TryLoadEncryptor()
    {
        if (_encryptor is not null)
        {
            return _encryptor;
        }

        try
        {
            return UseKey(MasterKeyFile.Load(KeyPath));
        }
        catch (MasterKeyException)
        {
            return null;
        }
    }

    // Kilit altında çağrılır. Anahtar yoksa dizin ve anahtar oluşturulur; var olan anahtar dosyasının üzerine asla
    // yazılmaz (MasterKeyFile.Create yalnız yeni dosya açar).
    private EnvelopeEncryptor Encryptor()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_encryptor is not null)
        {
            return _encryptor;
        }

        if (File.Exists(KeyPath))
        {
            return UseKey(MasterKeyFile.Load(KeyPath));
        }

        CreateDirectory();
        return UseKey(MasterKeyFile.Create(KeyPath));
    }

    private EnvelopeEncryptor UseKey(MasterKey key)
    {
        _key = key;
        return _encryptor = new EnvelopeEncryptor(key);
    }

    private void CreateDirectory()
    {
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(DataDirectory);
        }
        else
        {
            // Mod yalnız yeni oluşturulan dizine uygulanır; var olan dizinin izinleri işletmecinindir.
            Directory.CreateDirectory(DataDirectory, DirectoryMode);
        }
    }

    // Bilinmeyen alan yok sayılır; desteklenmeyen format_version (FromDocument) ve ayrıştırma hatası okunamaz kimliktir.
    private AgentIdentity? ReadIdentity(EnvelopeEncryptor encryptor)
    {
        var plaintext = ReadEncrypted(IdentityPath, MaxIdentityFileBytes, IdentityAad, encryptor);
        if (plaintext is null)
        {
            return null;
        }

        try
        {
            var document = JsonSerializer.Deserialize(plaintext, AgentJsonContext.Default.AgentIdentityDocument);
            return document is null ? null : AgentIdentity.FromDocument(document);
        }
        catch (JsonException)
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    // Boyut, açık tanıtıcıdan okunur; sınırı aşan dosya belleğe alınmaz.
    private static byte[]? ReadEncrypted(string path, long maxBytes, ReadOnlySpan<byte> associatedData, EnvelopeEncryptor encryptor)
    {
        byte[] envelope;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (stream.Length > maxBytes)
            {
                return null;
            }

            envelope = new byte[stream.Length];
            stream.ReadExactly(envelope);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return null;
        }

        try
        {
            return encryptor.Decrypt(envelope, associatedData);
        }
        catch (EnvelopeDecryptionException)
        {
            return null;
        }
    }

    // Rename'in yeni dizin girdisi ancak üst dizin fsync edilince kalıcıdır; aksi hâlde hemen sonraki bir güç kesintisinde
    // eski dosya geri gelebilir.
    private static void SyncDirectoryOnLinux(string directory)
    {
        if (OperatingSystem.IsLinux())
        {
            DirectorySync.Fsync(directory);
        }
    }

    private void WriteAtomic(string path, byte[] content)
    {
        var temp = path + TempSuffix;
        try
        {
            using (var stream = new FileStream(temp, TempFileOptions()))
            {
                stream.Write(content);
                stream.Flush(flushToDisk: true);
            }

            // Taşıma tek adımdır: okuyucu ya eski ya yeni dosyayı görür, yarım dosyayı görmez.
            File.Move(temp, path, overwrite: true);
        }
        catch (Exception)
        {
            DeleteLeftover(temp);
            throw;
        }

        // Taşımadan sonra: hata çağırana gider, ama dosya yeni içeriktedir (yazım geri alınmaz; yalnız kalıcılığı
        // belirsizdir) ve geçici dosya yoktur.
        SyncDirectory(Path.GetDirectoryName(path)!);
    }

    private static FileStreamOptions TempFileOptions()
    {
        var options = new FileStreamOptions
        {
            Mode = FileMode.Create,
            Access = FileAccess.Write,
            Share = FileShare.None,
            Options = FileOptions.WriteThrough,
        };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = OwnerReadWrite;
        }

        return options;
    }

    private static void DeleteLeftover(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Silinemeyen artık zararsızdır: sonraki yazım onu baştan yazar ve okuma onu hiç açmaz.
        }
    }
}

/// <summary>Açılışta okunan yerel durum.</summary>
/// <param name="Identity">Okunabilen kimlik; dosya yoksa ya da okunamadıysa null.</param>
/// <param name="CompressedSnapshot">Çözülmüş ama açılmamış (gzip) snapshot; dosya yoksa ya da okunamadıysa null.</param>
/// <param name="Unreadable">Okunamama nedenleri, oluşma sırasıyla.</param>
/// <param name="IdentitySet">
/// Çözülmüş ve iç biçimi okunmuş, açılmamış kimlik kümesi; okunması istenmediyse, dosya yoksa ya da okunamadıysa null.
/// </param>
internal sealed record AgentLocalState(
    AgentIdentity? Identity, byte[]? CompressedSnapshot, IReadOnlyList<string> Unreadable, IdentitySetFile? IdentitySet = null)
{
    internal static AgentLocalState Empty { get; } = new(null, null, []);
}
