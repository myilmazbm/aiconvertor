using AiConvertor.Api.Contracts.Errors;
using AiConvertor.ControlPlane.Http;

namespace AiConvertor.ControlPlane.Access;

/// <summary>
/// Süreç geneli parola doğrulama kapısı: aynı anda en çok <see cref="PasswordHashingOptions.MaxConcurrentHashes"/> PBKDF2
/// çağrısı genel yuvalarda çalışır. Ek olarak tek bir yuva giriş yolunun <see cref="LoginThrottle.LoopbackKey"/> istemci
/// anahtarına ayrılmıştır (K-025 2026-10-22 notu; 9cG-3): önce genel yuva denenir, doluysa ayrılmış yuvayı yalnız
/// ayrılmış yuva isteyen (<c>reservedSlot</c>) <c>loopback</c> anahtarlı çağrı alır. Giriş yolu onu yalnız
/// <c>loopback</c> anahtarında ister; parola değişikliği hiç istemez. <c>unknown</c>, <c>overflow</c> ve uzak anahtarlar
/// onu alamaz. Kapı beklenmez (<c>WaitAsync(0)</c>); yuva yoksa hash hesaplanmaz ve 429 ERR-703 <c>Retry-After: 1</c>
/// döner. Böylece anonim bir istemci parola doğrulamasıyla CPU'yu tüketemez; kimliksiz sel ve kimlikli parola
/// değişikliği seli yerel kurtarma girişini kapıda bekletemez.
/// </summary>
internal sealed class LoginGate(PasswordHashingOptions options)
{
    internal static readonly TimeSpan RetryAfter = TimeSpan.FromSeconds(1);

    private readonly SemaphoreSlim _slots = new(options.MaxConcurrentHashes, options.MaxConcurrentHashes);
    private readonly SemaphoreSlim _loopback = new(1, 1);

    /// <summary>
    /// Bir yuva alır ve <paramref name="work"/>'ü çalıştırır. <paramref name="clientKey"/> giriş kilidinin istemci
    /// anahtarıdır (konsol aktarımından sonra). Genel yuvalar doluyken ayrılmış yuvayı yalnız
    /// <paramref name="reservedSlot"/> true ve anahtar <see cref="LoginThrottle.LoopbackKey"/> olan çağrı alır.
    /// </summary>
    /// <param name="clientKey">İstemci anahtarı.</param>
    /// <param name="work">Yuvada çalışan iş (PBKDF2).</param>
    /// <param name="reservedSlot">Çağrı ayrılmış yuvayı isteyebilir mi: yalnız giriş yolu true geçer.</param>
    /// <exception cref="ManagementProblemException">Yuva yok: 429 ERR-703, <c>Retry-After: 1</c>.</exception>
    public async Task<T> RunAsync<T>(string clientKey, Func<T> work, bool reservedSlot)
    {
        ArgumentNullException.ThrowIfNull(clientKey);
        ArgumentNullException.ThrowIfNull(work);
        var slot = await _slots.WaitAsync(0) ? _slots
            : reservedSlot && string.Equals(clientKey, LoginThrottle.LoopbackKey, StringComparison.Ordinal)
                && await _loopback.WaitAsync(0)
                ? _loopback
                : throw new ManagementProblemException(ManagementErrors.TooManyAttempts, retryAfter: RetryAfter);

        try
        {
            return work();
        }
        finally
        {
            slot.Release();
        }
    }
}
