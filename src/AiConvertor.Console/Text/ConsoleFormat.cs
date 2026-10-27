using System.Globalization;

namespace AiConvertor.Console.Text;

/// <summary>
/// Konsolun sayı ve zaman yazımı (K-037 (f)): dilden ve süreç kültüründen bağımsızdır. Sayılar değişmez kültürle, zaman
/// UTC olarak <c>yyyy-MM-dd HH:mm:ss 'UTC'</c> biçiminde yazılır.
/// </summary>
internal static class ConsoleFormat
{
    /// <summary>Zaman biçimi.</summary>
    internal const string TimePattern = "yyyy-MM-dd HH:mm:ss 'UTC'";

    /// <summary>Sayı; ondalık ayırıcı noktadır (ör. <c>12.5</c>).</summary>
    internal static string Number(double value) => value.ToString(CultureInfo.InvariantCulture);

    /// <summary>Tam sayı; basamak ayırıcısı yoktur.</summary>
    internal static string Number(long value) => value.ToString(CultureInfo.InvariantCulture);

    /// <summary>UTC'ye çevrilmiş zaman (ör. <c>2026-10-16 08:00:00 UTC</c>).</summary>
    internal static string Time(DateTimeOffset value) =>
        value.UtcDateTime.ToString(TimePattern, CultureInfo.InvariantCulture);
}
