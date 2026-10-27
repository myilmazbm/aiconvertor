using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AiConvertor.Core.Configuration;

/// <summary>
/// Enum'ları yalnız <see cref="JsonStringEnumMemberNameAttribute"/> ile verilen adların tam yazımıyla okur ve yazar.
/// </summary>
/// <remarks>
/// Varsayılan <see cref="JsonStringEnumConverter"/> kullanılmaz: tam eşleşme bulamazsa büyük/küçük harf duyarsız
/// eşleşmeye düşer ve sayı, sayısal dize ya da virgülle birleştirilmiş adları da kabul edebilir. Snapshot biçimi
/// fail-closed olduğundan (MR-12) yalnız ordinal, büyük/küçük harf duyarlı tam eşleşme kabul edilir.
/// </remarks>
internal sealed class StrictEnumConverter<TEnum> : JsonConverter<TEnum>
    where TEnum : struct, Enum
{
    private readonly TEnum[] _values;
    private readonly byte[][] _utf8Names;
    private readonly JsonEncodedText[] _encodedNames;

    public StrictEnumConverter()
    {
        // Tablo örnek başına kurulur: static başlatıcıda fırlatılan istisna TypeInitializationException'a
        // sarılır ve tip bir daha kullanılamaz; adsız üye bir programlama hatasıdır ve doğrudan görünmelidir.
        var fields = typeof(TEnum).GetFields(BindingFlags.Public | BindingFlags.Static);
        _values = new TEnum[fields.Length];
        _utf8Names = new byte[fields.Length][];
        _encodedNames = new JsonEncodedText[fields.Length];

        for (var i = 0; i < fields.Length; i++)
        {
            var name = fields[i].GetCustomAttribute<JsonStringEnumMemberNameAttribute>()?.Name;
            if (string.IsNullOrEmpty(name))
            {
                throw new InvalidOperationException(
                    $"Enum member '{typeof(TEnum).Name}.{fields[i].Name}' has no JsonStringEnumMemberName.");
            }

            for (var j = 0; j < i; j++)
            {
                if (string.Equals(_encodedNames[j].Value, name, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException(
                        $"Enum '{typeof(TEnum).Name}' has a duplicate JSON name.");
                }
            }

            _values[i] = (TEnum)fields[i].GetValue(null)!;
            _utf8Names[i] = Encoding.UTF8.GetBytes(name);
            _encodedNames[i] = JsonEncodedText.Encode(name);
        }
    }

    public override TEnum Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        // Mesajsız JsonException: serileştirici yolu ekler; girdideki değer hata mesajına taşınmaz.
        if (reader.TokenType != JsonTokenType.String)
        {
            throw new JsonException();
        }

        for (var i = 0; i < _utf8Names.Length; i++)
        {
            if (reader.ValueTextEquals(_utf8Names[i]))
            {
                return _values[i];
            }
        }

        throw new JsonException();
    }

    public override void Write(Utf8JsonWriter writer, TEnum value, JsonSerializerOptions options)
    {
        for (var i = 0; i < _values.Length; i++)
        {
            if (EqualityComparer<TEnum>.Default.Equals(_values[i], value))
            {
                writer.WriteStringValue(_encodedNames[i]);
                return;
            }
        }

        // Tanımsız değer sayı olarak yazılsaydı okuyucu onu reddederdi; yazım da aynı sözleşmeye uyar.
        throw new JsonException($"Undefined value for enum '{typeof(TEnum).Name}'.");
    }
}
