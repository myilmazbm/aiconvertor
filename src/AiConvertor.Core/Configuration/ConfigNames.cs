using System.Buffers;
using System.Diagnostics.CodeAnalysis;

namespace AiConvertor.Core.Configuration;

/// <summary>
/// Yapılandırmadaki kimlik ve değişken adı kuralları ile sınırları (docs/snapshot-bicimi.md "Doğrulama kuralları").
/// Snapshot doğrulaması, Gateway'in tür kaydı ve kontrol düzlemi aynı kuralı buradan alır. Kurallar ordinaldir ve
/// makinenin kültüründen bağımsızdır.
/// </summary>
public static class ConfigNames
{
    /// <summary>Kimliğin ve değişken adının en büyük uzunluğu (karakter).</summary>
    public const int MaxIdentifierLength = 64;

    /// <summary>Bir değişken değerinin en büyük uzunluğu (karakter).</summary>
    public const int MaxVariableValueLength = 8192;

    /// <summary>Snapshot başına en çok değişken sayısı.</summary>
    public const int MaxVariableCount = 256;

    // Aralık denetimi değil küme: 'ı' ve 'İ' gibi ASCII dışı harfler kültürden bağımsız olarak reddedilir.
    private static readonly SearchValues<char> IdentifierChars =
        SearchValues.Create("-0123456789abcdefghijklmnopqrstuvwxyz");

    private static readonly SearchValues<char> VariableNameChars =
        SearchValues.Create("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_");

    /// <summary>
    /// Kimlik kuralı: 1–64 karakter, yalnız ASCII <c>[a-z0-9-]</c>. Ortam adı, proxy kimliği, politika kimliği ve
    /// politika türü için kullanılır.
    /// </summary>
    public static bool IsIdentifier([NotNullWhen(true)] string? value) =>
        value is { Length: >= 1 and <= MaxIdentifierLength } && !value.AsSpan().ContainsAnyExcept(IdentifierChars);

    /// <summary>Değişken adı kuralı: <c>[A-Z_][A-Z0-9_]{0,63}</c>.</summary>
    public static bool IsVariableName([NotNullWhen(true)] string? value) =>
        value is { Length: >= 1 and <= MaxIdentifierLength }
        && value[0] is '_' or (>= 'A' and <= 'Z')
        && !value.AsSpan().ContainsAnyExcept(VariableNameChars);
}
