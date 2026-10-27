using System.Globalization;

namespace AiConvertor.Storage;

/// <summary>
/// Yapılandırma veritabanının şeması bu binary ile kullanılamadığında fırlatılır; ör. veritabanı daha yeni bir sürümün
/// göçleriyle kurulmuşsa. Eski binary yeni şemaya yazmaz (fail-closed, docs/depolama.md "Göçler").
/// </summary>
public sealed class StoreSchemaException : Exception
{
    internal StoreSchemaException(long databaseVersion, long supportedVersion)
        : base(string.Create(
            CultureInfo.InvariantCulture,
            $"The configuration database schema version {databaseVersion} is newer than this binary supports ({supportedVersion})."))
    {
        DatabaseVersion = databaseVersion;
        SupportedVersion = supportedVersion;
    }

    /// <summary>Veritabanında kayıtlı en büyük göç sürümü.</summary>
    public long DatabaseVersion { get; }

    /// <summary>Bu binary'nin bildiği en büyük göç sürümü.</summary>
    public long SupportedVersion { get; }
}
