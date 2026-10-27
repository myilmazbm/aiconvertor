using System.Collections.Concurrent;
using System.IO.Compression;
using System.Security.Cryptography;
using AiConvertor.ControlPlane.Consumers;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Security;
using AiConvertor.Core.Security;
using AiConvertor.Core.Sync;
using AiConvertor.Identity.Sets;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Sync;

/// <summary>
/// Bir neslin bileşim sonucu: kümenin gzip baytları ya da sınır aşımı (<see cref="TooLarge"/>). Baytlar önbellektedir ve
/// bütün isteklere aynen yazılır; değiştirilmez. <see cref="object.ToString"/> baytları yazmaz.
/// </summary>
/// <param name="Generation">Gövdeyle aynı okuma işleminde okunan kimlik nesli; ETag budur.</param>
/// <param name="Gzip">Kümenin gzip baytları; sınır aşımında boştur.</param>
internal sealed record IdentitySetBody(long Generation, ReadOnlyMemory<byte> Gzip)
{
    /// <summary>Açılmış küme sınırı aştı; gövde yoktur ve istek 500 alır.</summary>
    public bool TooLarge { get; private init; }

    internal static IdentitySetBody Exceeded(long generation) =>
        new(generation, ReadOnlyMemory<byte>.Empty) { TooLarge = true };
}

/// <summary>
/// Ortamın kimlik kümesini bileştirir ve nesil başına önbelleğe alır (docs/senkron-protokolu.md "Kimlik kümesi"; K-028
/// (a), (h)). Bileşim tek okuma işlemindedir: nesil, <c>credential_set</c> ve <c>signing_key</c> belgeleri. Etkin
/// anahtarın zarfı çözülür; pasif anahtar yalnız genel anahtarını taşır. Aynı nesli çeken çok sayıda Worker tek bileşime
/// iner: ortam başına bir semafor bileşimi sıraya koyar ve bekleyenler aynı baytları alır.
/// </summary>
/// <remarks>
/// Giriş yalnız daha büyük nesille değiştirilir; nesil ortam silinse de monoton arttığı için (K-028 (a)) eski
/// enkarnasyonun baytları yeni enkarnasyonun hiçbir nesliyle eşleşmez. Bellek üst sınırı ortam sayısı × sıkıştırılmış en
/// büyük kümedir; ortam silinince <see cref="Forget"/> girişi bırakır.
/// </remarks>
internal sealed partial class IdentitySetComposer
{
    /// <summary>Sınır aşımı Error logu ortam başına bu aralıkta en çok bir kez yazılır.</summary>
    internal static readonly TimeSpan TooLargeLogInterval = TimeSpan.FromMinutes(1);

    private readonly ConcurrentDictionary<string, Slot> _slots = new(StringComparer.Ordinal);
    private readonly IConfigStore _store;
    private readonly SecretProtector _protector;
    private readonly TimeProvider _time;
    private readonly ILogger<IdentitySetComposer> _logger;
    private readonly int _maxBytes;
    private long _compositions;

    public IdentitySetComposer(IConfigStore store, SecretProtector protector, TimeProvider time,
        ILogger<IdentitySetComposer> logger)
        : this(store, protector, time, logger, SyncProtocol.MaxIdentitySetBytes)
    {
    }

    /// <summary>Açılmış küme sınırı verilen bileşen; yalnız testler (küçük sınırla aşım yolu).</summary>
    internal IdentitySetComposer(IConfigStore store, SecretProtector protector, TimeProvider time,
        ILogger<IdentitySetComposer> logger, int maxBytes)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxBytes, 1);
        _store = store;
        _protector = protector;
        _time = time;
        _logger = logger;
        _maxBytes = maxBytes;
    }

    /// <summary>Şimdiye kadar başlatılan bileşimlerin sayısı. Yalnız testler.</summary>
    internal long Compositions => Interlocked.Read(ref _compositions);

    /// <summary>Önbellekte girişi (ya da semaforu) olan ortamların sayısı. Yalnız testler.</summary>
    internal int Environments => _slots.Count;

    /// <summary>
    /// Ortamın en az <paramref name="generation"/> nesilli kümesi. Önbellekteki giriş yeterliyse o döner; değilse ortamın
    /// semaforu alınır, giriş yeniden denetlenir ve gerekirse bileşim yapılır.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// Bir zarf çözülemedi ya da depodaki nesil istenenden küçük (tutarsız depo); istekte 500.
    /// </exception>
    public async Task<IdentitySetBody> GetAsync(string environment, long generation, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrEmpty(environment);
        ArgumentOutOfRangeException.ThrowIfLessThan(generation, 1);
        var slot = _slots.GetOrAdd(environment, static _ => new Slot());
        if (Volatile.Read(ref slot.Body) is { } cached && cached.Generation >= generation)
        {
            return cached;
        }

        await slot.Gate.WaitAsync(ct);
        try
        {
            // Bekleme sırasında başka bir istek bileştirmiş olabilir.
            if (slot.Body is { } current && current.Generation >= generation)
            {
                return current;
            }

            var body = await ComposeAsync(environment, generation, slot, ct);
            if (slot.Body is null || body.Generation > slot.Body.Generation)
            {
                Volatile.Write(ref slot.Body, body);
            }

            return body;
        }
        finally
        {
            slot.Gate.Release();
        }
    }

    /// <summary>
    /// Ortamın girişini ve semaforunu bırakır (ortam silindi). Sürmekte olan bileşim bırakılan girişe yazar; sonraki istek
    /// yeni bir giriş kurar.
    /// </summary>
    public void Forget(string environment)
    {
        ArgumentException.ThrowIfNullOrEmpty(environment);
        _slots.TryRemove(environment, out _);
    }

    private async Task<IdentitySetBody> ComposeAsync(string environment, long requested, Slot slot, CancellationToken ct)
    {
        Interlocked.Increment(ref _compositions);
        long generation;
        IReadOnlyList<StoredDocument> sets;
        IReadOnlyList<StoredDocument> keys;
        await using (var read = await _store.BeginAsync(StoreAccess.Read, ct))
        {
            generation = await IdentityGenerations.ReadAsync(read, environment, ct);
            sets = await read.ListDocumentsAsync(DocumentKinds.CredentialSet, environment, ct);
            keys = await read.ListDocumentsAsync(DocumentKinds.SigningKey, environment, ct);
        }

        // Nesil monoton artar; çağıranın daha önce okuduğundan küçük nesil tutarsız depodur (fail-closed).
        if (generation < requested)
        {
            throw new InvalidOperationException("The identity generation is behind the requested generation.");
        }

        var set = new IdentitySet
        {
            Environment = environment,
            Generation = generation,
            Consumers = [.. sets.Select(Consumer)],
            SigningKeys = [.. keys.Select(stored => SigningKey(environment, stored))],
        };
        var json = IdentitySetSerializer.Write(set);
        try
        {
            if (json.Length > _maxBytes)
            {
                LogTooLargeOncePerInterval(environment, json.Length, slot);
                return IdentitySetBody.Exceeded(generation);
            }

            return new IdentitySetBody(generation, Compress(json));
        }
        finally
        {
            // Açılmış küme etkin özel anahtarı taşır; sıkıştırıldıktan sonra bellekte tutulmaz.
            CryptographicOperations.ZeroMemory(json);
        }
    }

    private IdentitySetConsumer Consumer(StoredDocument stored) => new()
    {
        Id = stored.Id,
        Credentials =
        [
            .. CredentialSetDocument.Read(stored, _logger).Credentials.Select(entry => new ConsumerCredential
            {
                Id = entry.Id,
                Type = entry.Type,
                Hash = entry.Hash,
                TokenTtlSeconds = entry.TokenTtlSeconds,
            }),
        ],
    };

    private SigningKeyEntry SigningKey(string environment, StoredDocument stored)
    {
        var document = SigningKeyDocument.Read(stored, _logger);
        if (!document.Active)
        {
            return new SigningKeyEntry { Kid = stored.Id, Active = false, PublicKey = document.PublicKey };
        }

        string privateKey;
        try
        {
            privateKey = SigningKeys.UnprotectPrivateKey(_protector, environment, stored.Id, document.PrivateKey!);
        }
        catch (EnvelopeDecryptionException)
        {
            // İç istisna taşınmaz: yönlendirici yalnız türü loglar; anahtar ve zarf hiçbir loga girmez.
            throw new InvalidOperationException("The identity set could not be composed.");
        }

        return new SigningKeyEntry { Kid = stored.Id, Active = true, PrivateKey = privateKey };
    }

    // Kümenin çoğu rastgele özet ve anahtardır: Optimal'in oran katkısı küçük, CPU maliyeti yüksektir.
    private static byte[] Compress(byte[] json)
    {
        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, CompressionLevel.Fastest, leaveOpen: true))
        {
            gzip.Write(json);
        }

        return output.ToArray();
    }

    // Ortamın semaforu tutulurken çağrılır; ortam başına yarış yoktur.
    private void LogTooLargeOncePerInterval(string environment, int bytes, Slot slot)
    {
        var now = _time.GetUtcNow();
        if (slot.LastTooLargeLog is { } last && now - last < TooLargeLogInterval)
        {
            return;
        }

        slot.LastTooLargeLog = now;
        LogTooLarge(_logger, environment, bytes);
    }

    [LoggerMessage(EventId = 1, EventName = "IdentitySetTooLarge", Level = LogLevel.Error,
        Message = "The identity set of environment {Environment} is {Bytes} bytes and exceeds the size limit; workers "
            + "cannot fetch it until it shrinks.")]
    private static partial void LogTooLarge(ILogger logger, string environment, int bytes);

    // Ortam başına giriş: nesil ve baytlar, bileşimi sıraya koyan semafor ve son sınır aşımı logunun anı. Semafor
    // AvailableWaitHandle kullanmadığı için dispose gerektirmez; bırakılan giriş GC'ye kalır.
    private sealed class Slot
    {
        public readonly SemaphoreSlim Gate = new(1, 1);
        public IdentitySetBody? Body;
        public DateTimeOffset? LastTooLargeLog;
    }
}
