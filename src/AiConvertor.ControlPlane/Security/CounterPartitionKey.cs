using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AiConvertor.ControlPlane.Audit;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Hosting;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Security;
using AiConvertor.Core.Sync;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Security;

/// <summary>
/// Sayaç bölümü anahtarı (K-027; docs/anahtar-yonetimi.md "Sayaç bölümü anahtarı"). Kontrol düzlemi her sayaç bölümünü
/// depoya yazmadan önce bu kuruluma özgü 32 baytlık anahtarla takma adlandırır: <c>h1:</c> ve küçük harf hex
/// HMAC-SHA256(UTF-8 <c>ortam ‖ 0x00 ‖ kapsam ‖ 0x00 ‖ bölüm</c>). Anahtar <c>system/counter-partition-key</c>
/// belgesinde zarf şifrelidir; yalnız bellekte açık tutulur ve Worker'a gönderilmez.
/// </summary>
/// <remarks>
/// <see cref="InitializeAsync"/>'ten önce <see cref="Pseudonymize"/> <see cref="InvalidOperationException"/>,
/// <see cref="Dispose"/>'tan sonra <see cref="ObjectDisposedException"/> verir. Anahtar, ham bölüm ve özet loga ya da hata
/// mesajına yazılmaz; <see cref="object.ToString"/> tip adıdır. Tip iç tiptir (6M-6): Host testleri depodaki satırları
/// sayar, özeti hesaplamaz.
/// </remarks>
internal sealed partial class CounterPartitionKey : IDisposable
{
    internal const string CreateAction = "system.counter_partition_key.create";
    internal const string AuditTarget = DocumentKinds.System + "/" + DocumentKinds.CounterPartitionKeyId;
    internal const string LoadFailedMessage = "The counter partition key could not be loaded.";

    /// <summary>Özetin biçim sürümü öneki.</summary>
    internal const string Prefix = "h1:";

    /// <summary>Anahtarın uzunluğu (bayt).</summary>
    internal const int KeyBytes = 32;

    /// <summary>Özetin uzunluğu: önek ve 64 küçük harf hex (67 karakter).</summary>
    internal const int DigestLength = 3 + (2 * HMACSHA256.HashSizeInBytes);

    /// <summary>Özet girdisinin en büyük uzunluğu (bayt): ortam adı, kapsam, bölüm ve iki ayırıcı.</summary>
    internal const int MaxInputBytes = ConfigNames.MaxIdentifierLength + (2 * SyncProtocol.MaxCounterKeyLength) + 2;

    private readonly SecretProtector? _protector;
    private readonly IConfigStore? _store;
    private readonly ILogger? _logger;
    private byte[]? _key;
    private int _disposed;

    internal CounterPartitionKey(SecretProtector protector, IConfigStore store, ILogger<CounterPartitionKey> logger)
    {
        _protector = protector;
        _store = store;
        _logger = logger;
    }

    private CounterPartitionKey(byte[] key) => _key = key;

    private byte[] Key
    {
        get
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            return Volatile.Read(ref _key) ?? throw new InvalidOperationException(
                "The counter partition key is not initialized; the control plane has not started.");
        }
    }

    /// <summary>
    /// Anahtar belgesini okuma işleminde okur ve yükler. Belge yoksa 32 rastgele baytlık anahtar üretilir; belge, bütün
    /// sayaç satırlarının ve imleçlerinin silinmesi ve <c>system.counter_partition_key.create</c> audit satırı aynı yazma
    /// işlemindedir. Ekleme başka bir örneğe kaybedilse de belge yeniden okunur ve onunki yüklenir ("yoksa ekle, sonra
    /// yeniden oku"). Belge yüklenemezse (zarf çözülemez, base64 değil, 32 bayt değil, şema sürümü farklı)
    /// <see cref="ControlPlaneConfigurationException"/> (<see cref="LoadFailedMessage"/>) fırlatılır; yeni anahtar
    /// üretilmez ve sayaçlar silinmez.
    /// </summary>
    public async Task InitializeAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Volatile.Read(ref _key) is not null || _store is null || _protector is null)
        {
            throw new InvalidOperationException("The counter partition key is already initialized.");
        }

        var document = await ReadAsync(_store, cancellationToken);
        if (document is null)
        {
            await TryCreateAsync(_store, _protector, cancellationToken);
            document = await ReadAsync(_store, cancellationToken) ?? throw LoadFailed();
        }

        var key = Load(document, _protector);
        if (Interlocked.CompareExchange(ref _key, key, null) is not null)
        {
            CryptographicOperations.ZeroMemory(key);
            throw new InvalidOperationException("The counter partition key is already initialized.");
        }
    }

    /// <summary>
    /// Bölümün depodaki takma adı: boş bölüm boş dize kalır (bölümsüz sayaç); diğerleri <see cref="DigestLength"/>
    /// karakterlik <c>h1:</c> özetidir. Aynı (ortam, kapsam, bölüm) aynı özeti verir; ortam ya da kapsam farklıysa özet de
    /// farklıdır. Çağrı ayırmasızdır, yalnız sonuç dizesini ayırır.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// Bir alan null, NUL karakteri taşıyor ya da girdi iç protokolün sınırlarını (<see cref="MaxInputBytes"/>) aşıyor.
    /// </exception>
    public string Pseudonymize(string environment, string scope, string partition)
    {
        var key = Key;
        ArgumentNullException.ThrowIfNull(partition);
        return partition.Length == 0 ? "" : Compute(key, environment, scope, partition);
    }

    /// <summary>Anahtar baytlarını sıfırlar; sonraki çağrılar <see cref="ObjectDisposedException"/> verir.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0 && Interlocked.Exchange(ref _key, null) is { } key)
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Bilinen anahtarla kurulmuş örnek (testler). Anahtar kopyalanır.</summary>
    internal static CounterPartitionKey FromKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != KeyBytes)
        {
            throw new ArgumentException("The counter partition key must be 32 bytes.", nameof(key));
        }

        return new CounterPartitionKey(key.ToArray());
    }

    /// <summary>Özet: <c>h1:</c> + küçük harf hex HMAC-SHA256(UTF-8 <c>ortam ‖ 0x00 ‖ kapsam ‖ 0x00 ‖ bölüm</c>).</summary>
    internal static string Compute(ReadOnlySpan<byte> key, string environment, string scope, string partition)
    {
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(partition);

        // Sınır yığın tamponunu korur; NUL yasağı ayırıcının tek anlamlı kalmasını sağlar. İletiler değer taşımaz.
        var length = Encoding.UTF8.GetByteCount(environment) + Encoding.UTF8.GetByteCount(scope)
            + Encoding.UTF8.GetByteCount(partition) + 2;
        if (length > MaxInputBytes || environment.Contains('\0', StringComparison.Ordinal)
            || scope.Contains('\0', StringComparison.Ordinal) || partition.Contains('\0', StringComparison.Ordinal))
        {
            throw new ArgumentException("The counter key exceeds the internal protocol limits.");
        }

        Span<byte> input = stackalloc byte[MaxInputBytes];
        var written = Encoding.UTF8.GetBytes(environment, input);
        input[written++] = 0;
        written += Encoding.UTF8.GetBytes(scope, input[written..]);
        input[written++] = 0;
        written += Encoding.UTF8.GetBytes(partition, input[written..]);

        Span<byte> hash = stackalloc byte[HMACSHA256.HashSizeInBytes];
        HMACSHA256.HashData(key, input[..written], hash);
        Span<char> digest = stackalloc char[DigestLength];
        Prefix.CopyTo(digest);
        Convert.TryToHexStringLower(hash, digest[Prefix.Length..], out _);
        return new string(digest);
    }

    private static async Task<StoredDocument?> ReadAsync(IConfigStore store, CancellationToken ct)
    {
        await using var read = await store.BeginAsync(StoreAccess.Read, ct);
        return await read.GetDocumentAsync(DocumentKinds.System, "", DocumentKinds.CounterPartitionKeyId, ct);
    }

    // Eklemeyi kazanan örnek boşaltır: depodaki her satır geçerli anahtarla özetlenmiş olur (M6 geçişi, belge kaybı,
    // M6 öncesi yedekten geri yükleme). Kaybeden örneğin işlemi commit edilmeden geri alınır.
    private async Task TryCreateAsync(IConfigStore store, SecretProtector protector, CancellationToken ct)
    {
        var key = RandomNumberGenerator.GetBytes(KeyBytes);
        try
        {
            var json = new CounterPartitionKeyDocument
            {
                Key = protector.Protect(Convert.ToBase64String(key), CounterPartitionKeyDocument.AssociatedData),
            }.ToJson();
            await using var transaction = await store.BeginAsync(StoreAccess.Write, ct);
            if (!await transaction.TryInsertDocumentAsync(new DocumentWrite(DocumentKinds.System, "",
                    DocumentKinds.CounterPartitionKeyId, DocumentKinds.CurrentVersion, json), ct))
            {
                return;
            }

            // Tek seferlik tam silme: sınır yoktur.
            await transaction.DeleteExpiredCountersAsync(long.MaxValue, int.MaxValue, ct);
            await transaction.DeleteStaleCounterCursorsAsync(DateTimeOffset.MaxValue, ct);
            await AuditLog.AppendAsync(transaction, null, CreateAction, AuditTarget, null, ct);
            await transaction.CommitAsync(ct);
            LogCreated(_logger!);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    // İç istisna taşınmaz: başlatma hatası loglanır ve iç istisnanın mesajı belge içeriğinden parça taşıyabilir.
    private static byte[] Load(StoredDocument document, SecretProtector protector)
    {
        if (document.SchemaVersion != DocumentKinds.CurrentVersion)
        {
            throw LoadFailed();
        }

        byte[]? key = null;
        try
        {
            var content = JsonSerializer.Deserialize(document.Json,
                ControlPlaneJsonContext.Default.CounterPartitionKeyDocument) ?? throw new JsonException();
            key = Convert.FromBase64String(protector.Unprotect(content.Key, CounterPartitionKeyDocument.AssociatedData));
            if (key.Length == KeyBytes)
            {
                var loaded = key;
                key = null;
                return loaded;
            }
        }
        catch (Exception ex) when (ex is JsonException or EnvelopeDecryptionException or FormatException)
        {
            // Aşağıdaki sabit mesajlı hata fırlatılır.
        }
        finally
        {
            if (key is not null)
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }

        throw LoadFailed();
    }

    private static ControlPlaneConfigurationException LoadFailed() => new(LoadFailedMessage);

    [LoggerMessage(EventId = 1, EventName = "CounterPartitionKeyCreated", Level = LogLevel.Information,
        Message = "Created the counter partition key; stored counters and counter cursors were cleared.")]
    private static partial void LogCreated(ILogger logger);
}
