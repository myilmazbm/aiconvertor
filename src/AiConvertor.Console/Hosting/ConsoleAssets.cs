using System.Collections.Frozen;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.Console.Hosting;

/// <summary>
/// Konsolun gömülü kaynakları (K-037 (e)): stil dosyası ve dil katalogları derlemenin içindedir; disk, <c>wwwroot</c> ve
/// statik web varlığı yoktur. Gömülü kaynak yalnız burada okunur (Architecture.Tests <c>ConsoleUsageTests</c> (d)).
/// Varlıklar <c>GET /console/assets/{name}</c> ile sunulur; ad yalnız bilinen listeden eşleşir.
/// </summary>
internal static class ConsoleAssets
{
    /// <summary>Stil dosyasının yolu (CSP <c>style-src 'self'</c>'in tek kaynağı).</summary>
    internal const string StylesheetPath = "/console/assets/console.css";

    private const string ResourcePrefix = "AiConvertor.Console.";

    private static readonly FrozenDictionary<string, Asset> Assets = new Dictionary<string, Asset>(StringComparer.Ordinal)
    {
        ["console.css"] = new(Read("Assets.console.css"), "text/css; charset=utf-8"),
    }.ToFrozenDictionary(StringComparer.Ordinal);

    /// <summary>Bir dilin katalogunun UTF-8 baytları (<c>Text/&lt;dil&gt;.json</c>).</summary>
    internal static byte[] Catalog(string culture) => Read("Text." + culture + ".json");

    /// <summary>Varlık ucu: bilinen ad 200 ve içerik tipi, bilinmeyen ad 404.</summary>
    internal static Task ServeAsync(HttpContext context, string name)
    {
        ArgumentNullException.ThrowIfNull(context);
        var response = context.Response;
        if (!Assets.TryGetValue(name, out var asset))
        {
            response.StatusCode = StatusCodes.Status404NotFound;
            return Task.CompletedTask;
        }

        response.ContentType = asset.ContentType;
        response.ContentLength = asset.Content.Length;
        return response.Body.WriteAsync(asset.Content, context.RequestAborted).AsTask();
    }

    private static byte[] Read(string name)
    {
        using var stream = typeof(ConsoleAssets).Assembly.GetManifestResourceStream(ResourcePrefix + name)
            ?? throw new InvalidOperationException($"Console resource '{name}' is missing.");
        var content = new byte[stream.Length];
        stream.ReadExactly(content);
        return content;
    }

    private sealed record Asset(byte[] Content, string ContentType);
}
