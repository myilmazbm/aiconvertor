using System.Net;

namespace AiConvertor.Core.Outbound;

/// <summary>
/// Outbound Guard'ın ad çözücüsü. Guard bağlantı başına bir kez çağırır ve dönen adreslerin tamamını denetler;
/// testler DNS rebinding senaryolarını bu arayüzle kurar.
/// </summary>
public interface IDnsResolver
{
    /// <summary><paramref name="host"/> adını IP adreslerine çözer.</summary>
    ValueTask<IPAddress[]> ResolveAsync(string host, CancellationToken cancellationToken);
}
