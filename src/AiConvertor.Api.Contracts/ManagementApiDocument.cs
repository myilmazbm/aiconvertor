namespace AiConvertor.Api.Contracts;

/// <summary>
/// Yayımlanan <c>/v1</c> OpenAPI belgesi (docs/api/yonetim-api-v1.json). Belge elle yazılır ve sözleşmenin tek
/// kaynağıdır (OpenAPI-first, K-022); derlemeye gömülü kaynak olarak girer ve <c>GET /v1/openapi.json</c> onu
/// olduğu gibi döner.
/// </summary>
public static class ManagementApiDocument
{
    internal const string ResourceName = "AiConvertor.Api.Contracts.yonetim-api-v1.json";

    /// <summary>Belgenin UTF-8 baytları; ilk erişimde bir kez okunur.</summary>
    public static ReadOnlyMemory<byte> Utf8 { get; } = Load();

    // Gömülü kaynak derlemenin belleğinden okunur (disk G/Ç'si yoktur). Kaynak yoksa derleme bozuktur: fail-closed.
    private static byte[] Load()
    {
        using var stream = typeof(ManagementApiDocument).Assembly.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidOperationException("The embedded OpenAPI document is missing.");
        var bytes = new byte[stream.Length];
        stream.ReadExactly(bytes);
        return bytes;
    }
}
