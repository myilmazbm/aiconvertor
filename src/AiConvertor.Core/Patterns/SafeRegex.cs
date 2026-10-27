using System.Diagnostics.CodeAnalysis;
using System.Text.RegularExpressions;

namespace AiConvertor.Core.Patterns;

/// <summary>
/// Kullanıcı tanımlı düzenli ifadelerin tek kurucusu (MR-15, docs/mimari.md §7). Desenler yalnız lineer zamanlı
/// motorla (<see cref="RegexOptions.NonBacktracking"/>) derlenir; ReDoS'a açık geri izlemeli eşleşme kurulamaz.
/// Bu kural mimari testle (SafeRegexUsageTests) zorlanır.
/// </summary>
public static class SafeRegex
{
    /// <summary>Sarmalayıcının genel desen uzunluğu tavanı. Alan bazındaki daha dar sınırları çağıran uygular.</summary>
    public const int MaxPatternLength = 4096;

    // CultureInvariant: (?i) gibi satır içi seçenekler makinenin kültüründen (tr-TR 'I/ı') etkilenmesin.
    private const RegexOptions Options = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant;

    // Mesajlar sabittir: istisna mesajı deseni içerir ve desen bir secret taşıyabilir.
    private const string TooLongError = "Pattern exceeds the maximum length.";
    private const string UnsupportedError =
        "Pattern uses a construct the linear-time engine does not support (backreference, lookaround, " +
        "atomic group) or is too complex.";
    private const string SyntaxError = "Pattern has invalid syntax.";

    /// <summary>
    /// <paramref name="pattern"/> desenini lineer zamanlı motorla derler. Desen <see cref="MaxPatternLength"/>'i
    /// aşarsa, motorun desteklemediği bir yapı içerirse ya da sözdizimi bozuksa false döner; bu durumda
    /// <paramref name="error"/> deseni içermeyen sabit bir İngilizce açıklamadır.
    /// </summary>
    public static bool TryCreate(
        string pattern,
        [NotNullWhen(true)] out Regex? regex,
        [NotNullWhen(false)] out string? error)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        regex = null;
        if (pattern.Length > MaxPatternLength)
        {
            error = TooLongError;
            return false;
        }

        try
        {
            regex = new Regex(pattern, Options);
            error = null;
            return true;
        }
        catch (NotSupportedException)
        {
            // Geri başvuru, lookaround, atomik grup ve motorun boyut sınırını aşan desenler.
            error = UnsupportedError;
        }
        catch (ArgumentException)
        {
            // RegexParseException bir ArgumentException'dır.
            error = SyntaxError;
        }

        return false;
    }
}
