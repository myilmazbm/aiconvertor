using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace AiConvertor.Core.Sync;

/// <summary>İç protokol mesajlarını okuma ve yazma yardımcıları. Sunucu katı, istemci gevşek okur (K-022).</summary>
public static class SyncJson
{
    /// <summary>
    /// Katı okur. Bozuk JSON, bilinmeyen alan, eksik zorunlu alan, <c>null</c> kök ve
    /// <see cref="SyncProtocol.MaxJsonBodyBytes"/>'ı aşan girdide false döner; girdi yüzünden istisna fırlatmaz.
    /// </summary>
    /// <param name="typeInfo">Katı bir bağlamın meta verisi (ör. <c>SyncJsonContext.Default.EnrollRequest</c>).</param>
    /// <exception cref="ArgumentException">Meta veri bilinmeyen alanları reddetmiyor.</exception>
    public static bool TryReadStrict<T>(
        ReadOnlySpan<byte> utf8, JsonTypeInfo<T> typeInfo, [NotNullWhen(true)] out T? value) =>
        TryReadStrict(utf8, typeInfo, SyncProtocol.MaxJsonBodyBytes, out value);

    /// <summary>
    /// Katı okur; sınır <paramref name="maxBytes"/>'tır (ör. <c>counters</c> ucunda
    /// <see cref="SyncProtocol.MaxCounterBodyBytes"/>). Diğer kurallar sınırsız aşırı yüklemeyle aynıdır.
    /// </summary>
    /// <param name="maxBytes">Kabul edilen en büyük gövde (bayt); 1..<see cref="SyncProtocol.MaxInternalBodyBytes"/>.</param>
    /// <exception cref="ArgumentException">Meta veri bilinmeyen alanları reddetmiyor.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxBytes"/> aralık dışında.</exception>
    public static bool TryReadStrict<T>(
        ReadOnlySpan<byte> utf8, JsonTypeInfo<T> typeInfo, int maxBytes, [NotNullWhen(true)] out T? value)
    {
        ArgumentNullException.ThrowIfNull(typeInfo);

        // Gevşek meta veriyle çağrılırsa "katı" okuma bilinmeyen alanı sessizce kabul ederdi; fail-closed.
        if (typeInfo.Options.UnmappedMemberHandling != JsonUnmappedMemberHandling.Disallow)
        {
            throw new ArgumentException("A strict JSON type info is required.", nameof(typeInfo));
        }

        // Üst sınır, bir çağıranın sınırı yanlışlıkla kaldırmasını önler: CP isteği bundan büyük gövdeyi hiç okumaz.
        ArgumentOutOfRangeException.ThrowIfLessThan(maxBytes, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(maxBytes, SyncProtocol.MaxInternalBodyBytes);

        value = default;
        if (utf8.Length > maxBytes)
        {
            return false;
        }

        try
        {
            value = JsonSerializer.Deserialize(utf8, typeInfo);
        }
        catch (JsonException)
        {
            return false;
        }

        return value is not null;
    }

    /// <summary>Gevşek okur (<c>SyncJsonContext.Client</c> meta verisiyle). Bozuk JSON'da ve <c>null</c> kökte
    /// <see cref="JsonException"/> fırlatır.</summary>
    public static T ReadClient<T>(ReadOnlySpan<byte> utf8, JsonTypeInfo<T> typeInfo)
    {
        ArgumentNullException.ThrowIfNull(typeInfo);
        return JsonSerializer.Deserialize(utf8, typeInfo) ?? throw new JsonException("The JSON root must not be null.");
    }

    /// <summary>Değeri girintisiz UTF-8 JSON olarak yazar.</summary>
    public static byte[] Write<T>(T value, JsonTypeInfo<T> typeInfo)
    {
        ArgumentNullException.ThrowIfNull(typeInfo);
        return JsonSerializer.SerializeToUtf8Bytes(value, typeInfo);
    }
}
