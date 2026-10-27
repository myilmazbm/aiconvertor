using System.Buffers;
using System.Globalization;
using System.Text.Json;
using AiConvertor.Core.Configuration;

namespace AiConvertor.Policies.Configuration;

/// <summary>Bir değerin kuralını ihlal ettiği durumun kodu ve sabit mesajı.</summary>
internal readonly record struct ValueIssue(string Code, string Message);

/// <summary>
/// Yerleşik politika fabrikalarının ortak katı config okuyucusu (docs/politikalar.md "Yapılandırma okuma kuralları").
/// Hataları biriktirir; okuma metotları hata durumunda varsayılan değer döndürür.
/// </summary>
/// <remarks>
/// Sıra: nesne denetimi → bilinmeyen özellikler (belge sırasıyla) → bilinen alanlar (şema sırasıyla, alan başına tek
/// hata) → alanlar arası kurallar (yalnız <see cref="HasErrors"/> false ise; fabrika çalıştırır). Mesajlar değer
/// içermez: çözülmüş config secret taşıyabilir.
/// </remarks>
internal sealed class PolicyConfigReader
{
    internal const string NotObjectMessage = "Value must be a JSON object.";
    internal const string NotStringMessage = "Value must be a string.";
    internal const string NotBooleanMessage = "Value must be a boolean.";
    internal const string TooManyItemsMessage = "Too many items.";
    internal const string TooFewItemsMessage = "Too few items.";
    internal const string InvalidEnumMessage = "Value is not one of the allowed values.";
    internal const string ReservedEnumMessage = "Value is reserved and not supported in this version.";

    private static readonly SearchValues<char> SegmentChars =
        SearchValues.Create("-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz");

    private readonly List<ConfigError> _errors = [];

    public IReadOnlyList<ConfigError> Errors => _errors;

    public bool HasErrors => _errors.Count > 0;

    public void Add(string path, string code, string message) => _errors.Add(new ConfigError(path, code, message));

    /// <summary>Ad güvenli bir yol segmentiyse (1–64 karakter, ASCII harf, rakam, <c>-</c>, <c>_</c>) <c>path.name</c>, değilse <paramref name="path"/>.</summary>
    /// <remarks>Kullanıcı denetimindeki ad (satır sonu, <c>.</c>, <c>[</c>) yola ve oradan loga girmez.</remarks>
    public static string Child(string path, string name) =>
        name.Length is > 0 and <= 64 && !name.AsSpan().ContainsAnyExcept(SegmentChars) ? path + "." + name : path;

    public static string Item(string path, int index) =>
        string.Create(CultureInfo.InvariantCulture, $"{path}[{index}]");

    /// <summary>Şema nesnesini açar: nesne değilse tek hata; nesneyse bilinmeyen özellikleri belge sırasıyla raporlar.</summary>
    public bool BeginObject(JsonElement element, string path, ReadOnlySpan<string> knownNames)
    {
        if (!HasKind(element, JsonValueKind.Object, path, NotObjectMessage))
        {
            return false;
        }

        foreach (var property in element.EnumerateObject())
        {
            // Eşitlik ordinaldir ve büyük/küçük harf duyarlıdır: "Allow" bilinmeyen alandır.
            if (!knownNames.Contains(property.Name))
            {
                Add(Child(path, property.Name), ConfigErrorCodes.InvalidPolicyConfig, "Unknown property.");
            }
        }

        return true;
    }

    /// <summary>İsteğe bağlı nesne alanı: yoksa false; nesne değilse alanın yolunda hata ve false.</summary>
    public bool TryReadObject(JsonElement obj, string path, string name, out JsonElement value, out string fieldPath) =>
        TryGetField(obj, path, name, required: false, out value, out fieldPath)
        && HasKind(value, JsonValueKind.Object, fieldPath, NotObjectMessage);

    /// <summary>Tam sayı alanı. <paramref name="defaultValue"/> null ise alan zorunludur.</summary>
    public long ReadInt64(JsonElement obj, string path, string name, long min, long max, long? defaultValue)
    {
        if (!TryGetField(obj, path, name, defaultValue is null, out var value, out var fieldPath))
        {
            return defaultValue ?? 0;
        }

        // TryGetInt64 kesirli ve üslü yazımı (1.5, 1e2) reddeder; dize olarak yazılmış sayı tip hatasıdır.
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt64(out var number))
        {
            Add(fieldPath, ConfigErrorCodes.InvalidPolicyConfig, "Value must be an integer.");
            return 0;
        }

        if (number < min || number > max)
        {
            Add(fieldPath, ConfigErrorCodes.OutOfRange, "Value is out of range.");
            return 0;
        }

        return number;
    }

    /// <summary>İsteğe bağlı boolean alanı; yoksa ya da hatalıysa <paramref name="defaultValue"/>.</summary>
    public bool ReadBoolean(JsonElement obj, string path, string name, bool defaultValue)
    {
        if (!TryGetField(obj, path, name, required: false, out var value, out var fieldPath))
        {
            return defaultValue;
        }

        // Dize olarak yazılmış "true" ya da 1 tip hatasıdır.
        if (value.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            return value.GetBoolean();
        }

        Add(fieldPath, ConfigErrorCodes.InvalidPolicyConfig, NotBooleanMessage);
        return defaultValue;
    }

    /// <summary>
    /// Dize alanı; yoksa <paramref name="defaultValue"/>, hatada null. <paramref name="defaultValue"/> null ise alan
    /// zorunludur. Önce tip, sonra <paramref name="rule"/> denetlenir; kural ihlali kuralın kodu ve mesajıyla alanın
    /// yolundadır.
    /// </summary>
    public string? ReadString(JsonElement obj, string path, string name, string? defaultValue,
        Func<string, ValueIssue?> rule)
    {
        if (!TryGetField(obj, path, name, defaultValue is null, out var value, out var fieldPath))
        {
            return defaultValue;
        }

        if (!HasKind(value, JsonValueKind.String, fieldPath, NotStringMessage))
        {
            return null;
        }

        var text = value.GetString()!;
        if (rule(text) is { } issue)
        {
            Add(fieldPath, issue.Code, issue.Message);
            return null;
        }

        return text;
    }

    /// <summary>
    /// Enum dizesi; izinli değerin kendisini, hatada null döndürür. <paramref name="defaultValue"/> null ise alan
    /// zorunludur. Karşılaştırma ordinaldir: değerler küçük harfle yazılır.
    /// </summary>
    public string? ReadEnum(JsonElement obj, string path, string name, ReadOnlySpan<string> allowed,
        ReadOnlySpan<string> reserved, string? defaultValue)
    {
        if (!TryGetField(obj, path, name, defaultValue is null, out var value, out var fieldPath))
        {
            return defaultValue;
        }

        if (!HasKind(value, JsonValueKind.String, fieldPath, NotStringMessage))
        {
            return null;
        }

        var index = allowed.IndexOf(value.GetString()!);
        if (index >= 0)
        {
            return allowed[index];
        }

        var isReserved = reserved.Contains(value.GetString()!);
        Add(fieldPath, isReserved ? ConfigErrorCodes.UnsupportedValue : ConfigErrorCodes.InvalidValue,
            isReserved ? ReservedEnumMessage : InvalidEnumMessage);
        return null;
    }

    /// <summary>
    /// Dize dizisi; yoksa ya da hatalıysa boş. <paramref name="required"/> ise eksik alan hatadır. Uzunluk
    /// <paramref name="minLength"/>–<paramref name="maxLength"/> dışındaysa öğeler denetlenmez. Her öğede önce tip, sonra
    /// <paramref name="itemRule"/> denetlenir; hatalar öğenin <c>[k]</c> yolundadır.
    /// </summary>
    public string[] ReadStringArray(JsonElement obj, string path, string name, int maxLength,
        Func<string, ValueIssue?> itemRule, int minLength = 0, bool required = false)
    {
        if (!TryGetField(obj, path, name, required, out var value, out var fieldPath)
            || !HasKind(value, JsonValueKind.Array, fieldPath, "Value must be an array."))
        {
            return [];
        }

        if (value.GetArrayLength() > maxLength || value.GetArrayLength() < minLength)
        {
            Add(fieldPath, ConfigErrorCodes.OutOfRange,
                value.GetArrayLength() > maxLength ? TooManyItemsMessage : TooFewItemsMessage);
            return [];
        }

        var start = _errors.Count;
        var items = new string[value.GetArrayLength()];
        for (var k = 0; k < items.Length; k++)
        {
            var itemPath = Item(fieldPath, k);
            if (HasKind(value[k], JsonValueKind.String, itemPath, NotStringMessage)
                && itemRule(items[k] = value[k].GetString()!) is { } issue)
            {
                Add(itemPath, issue.Code, issue.Message);
            }
        }

        // Hatalı dizide null öğe kalabilir; çağırana yarım dizi verilmez.
        return _errors.Count == start ? items : [];
    }

    private bool TryGetField(JsonElement obj, string path, string name, bool required, out JsonElement value,
        out string fieldPath)
    {
        fieldPath = Child(path, name);
        var found = obj.TryGetProperty(name, out value);
        if (!found && required)
        {
            Add(fieldPath, ConfigErrorCodes.InvalidPolicyConfig, "Required property is missing.");
        }

        return found;
    }

    // Yanlış JSON tipi alanın yolunda invalid_policy_config'tir.
    private bool HasKind(JsonElement value, JsonValueKind kind, string path, string message)
    {
        var matches = value.ValueKind == kind;
        if (!matches)
        {
            Add(path, ConfigErrorCodes.InvalidPolicyConfig, message);
        }

        return matches;
    }
}
