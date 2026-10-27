namespace AiConvertor.Api.Contracts.Auth;

/// <summary>
/// Konsol girişi aktarımının başlık adları (K-025 2026-10-17 eki, K-037 (d); docs/yonetim-api.md "Giriş ve kısıtlama").
/// Konsol, tarayıcı bağlantısının uzak ve yerel adresini süreç başına aktarım anahtarıyla bu başlıklarda iletir. Kontrol
/// düzlemi başlıkları yalnız <c>login</c>'de, yalnız <c>loopback</c> anahtarlı bağlantıda ve anahtar sabit zamanlı
/// eşleşirse okur; aksi halde üçü de yok sayılır. Başlıklar loglanmaz ve başka uçta okunmaz.
/// </summary>
public static class ConsoleRelayHeaders
{
    /// <summary>Aktarım anahtarı: 32 baytın dolgusuz base64url metni (43 karakter).</summary>
    public const string Key = "X-AiConvertor-Console-Key";

    /// <summary>Tarayıcı bağlantısının uzak adresi (IP metni, en çok 45 karakter).</summary>
    public const string Client = "X-AiConvertor-Console-Client";

    /// <summary>Tarayıcı bağlantısının yerel adresi (IP metni, en çok 45 karakter).</summary>
    public const string Local = "X-AiConvertor-Console-Local";
}
