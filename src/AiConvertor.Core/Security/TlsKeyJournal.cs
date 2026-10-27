using System.Buffers;
using System.Globalization;
using System.Text;

namespace AiConvertor.Core.Security;

/// <summary>
/// Windows'ta <see cref="TlsCertificates.PrepareForTls(System.Security.Cryptography.X509Certificates.X509Certificate2)"/>'in
/// kullanıcının anahtar deposunda bıraktığı kalıcı anahtarların süreç günlüğü (M9d, 9T3-4). Süreç bırakmadan biterse
/// anahtar depoda kalır; sonraki başlangıç günlükteki adları siler (<see cref="TlsCertificates.RemoveOrphanedKeys(string)"/>).
/// </summary>
/// <remarks>
/// Dosya <c>&lt;dizin&gt;/&lt;pid&gt;-&lt;süreç başlangıcının UTC tick'i&gt;.keys</c>'tir. Satırlar UTF-8'dir ve <c>\n</c> ile
/// biter: <c>+\t&lt;sağlayıcı&gt;\t&lt;u|m&gt;\t&lt;ad&gt;</c> hazırlama, <c>-\t…</c> bırakmadır; <c>u</c> kullanıcı,
/// <c>m</c> makine anahtarıdır. Ad <c>^[A-Za-z0-9{}._-]{1,128}$</c>'e, sağlayıcı <c>^[A-Za-z0-9 ._-]{1,128}$</c>'e
/// uymazsa satır yazılmaz; okunurken atlanır. Satır yazımı, ayrıştırma ve günlük dosyalarının işlenmesi buradadır; anahtarı
/// açan ve silen kod yalnız <see cref="TlsCertificates"/>'tadır (Architecture.Tests anahtar kullanım kuralı). Bu dosya
/// platformun anahtar tiplerini kullanmaz.
/// </remarks>
internal sealed class TlsKeyJournal
{
    internal const string Extension = ".keys";
    internal const int MaxFieldLength = 128;
    internal const char PreparedMark = '+';
    internal const char ReleasedMark = '-';

    private const string Letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    private static readonly SearchValues<char> NameChars = SearchValues.Create(Letters + "{}._-");
    private static readonly SearchValues<char> ProviderChars = SearchValues.Create(Letters + " ._-");

    // Geçersiz bayt U+FFFD olur; o satır ad kuralına uymaz ve atlanır.
    private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: false);

    private readonly Lock _lock = new();

    /// <param name="directory">Günlük dizini; tam yola çevrilir. Yoksa ilk satırda oluşturulur.</param>
    /// <param name="processId">Günlüğün sahibi sürecin kimliği.</param>
    /// <param name="processStartTicks">Sahip sürecin başlangıç anının UTC tick'i; PID yeniden kullanımını ayırır.</param>
    /// <exception cref="ArgumentException"><paramref name="directory"/> boş.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Kimlik ya da tick negatif.</exception>
    internal TlsKeyJournal(string directory, int processId, long processStartTicks)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        ArgumentOutOfRangeException.ThrowIfNegative(processId);
        ArgumentOutOfRangeException.ThrowIfNegative(processStartTicks);
        DirectoryPath = NormalizeDirectory(directory);
        ProcessId = processId;
        ProcessStartTicks = processStartTicks;
        FilePath = Path.Combine(DirectoryPath, FileName(processId, processStartTicks));
    }

    internal string DirectoryPath { get; }

    internal int ProcessId { get; }

    internal long ProcessStartTicks { get; }

    internal string FilePath { get; }

    /// <summary>Dizinin karşılaştırılan biçimi: tam yol, sondaki ayırıcı olmadan.</summary>
    internal static string NormalizeDirectory(string directory) =>
        Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));

    internal static string FileName(int processId, long processStartTicks) =>
        string.Create(CultureInfo.InvariantCulture, $"{processId}-{processStartTicks}{Extension}");

    /// <summary>Dosya adı <see cref="FileName"/>'in ürettiği biçimdeyse (başında sıfır, işaret ve boşluk yok) true.</summary>
    internal static bool TryParseFileName(string fileName, out int processId, out long processStartTicks)
    {
        processId = 0;
        processStartTicks = 0;
        if (!fileName.EndsWith(Extension, StringComparison.Ordinal))
        {
            return false;
        }

        var stem = fileName.AsSpan(0, fileName.Length - Extension.Length);
        var dash = stem.IndexOf('-');
        return dash > 0
            && int.TryParse(stem[..dash], NumberStyles.None, CultureInfo.InvariantCulture, out processId)
            && long.TryParse(stem[(dash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out processStartTicks)
            && string.Equals(FileName(processId, processStartTicks), fileName, StringComparison.Ordinal);
    }

    internal static bool IsValidName(ReadOnlySpan<char> name) => IsValid(name, NameChars);

    internal static bool IsValidProvider(ReadOnlySpan<char> provider) => IsValid(provider, ProviderChars);

    /// <summary>Satırı <c>\n</c> ile döndürür; işaret, ad ya da sağlayıcı kurala uymazsa null.</summary>
    internal static string? FormatLine(char mark, TlsKeyJournalEntry entry) =>
        (mark is PreparedMark or ReleasedMark) && IsValidProvider(entry.Provider) && IsValidName(entry.Name)
            ? string.Create(CultureInfo.InvariantCulture,
                $"{mark}\t{entry.Provider}\t{(entry.MachineKey ? 'm' : 'u')}\t{entry.Name}\n")
            : null;

    /// <summary>Satır sonu karakteri olmayan tek satırı ayrıştırır; biçim ya da ad kuralı tutmazsa false.</summary>
    internal static bool TryParseLine(ReadOnlySpan<char> line, out char mark, out TlsKeyJournalEntry entry)
    {
        mark = default;
        entry = default;
        Span<Range> fields = stackalloc Range[5];
        if (line.Split(fields, '\t') != 4)
        {
            return false;
        }

        var markField = line[fields[0]];
        var provider = line[fields[1]];
        var scope = line[fields[2]];
        var name = line[fields[3]];
        if (markField.Length != 1 || markField[0] is not (PreparedMark or ReleasedMark)
            || scope.Length != 1 || scope[0] is not ('u' or 'm')
            || !IsValidProvider(provider) || !IsValidName(name))
        {
            return false;
        }

        mark = markField[0];
        entry = new TlsKeyJournalEntry(provider.ToString(), scope[0] == 'm', name.ToString());
        return true;
    }

    /// <summary>
    /// Akıştaki hazırlanıp bırakılmamış girdiler, ilk hazırlama sırasıyla. Yalnız <c>\n</c> ile biten satırlar okunur:
    /// süreç yazarken ölürse yarıda kalan son satır yok sayılır. Biçimsiz satır atlanır.
    /// </summary>
    internal static IReadOnlyList<TlsKeyJournalEntry> ReadPending(Stream stream)
    {
        using var reader = new StreamReader(stream, Utf8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
        var text = reader.ReadToEnd().AsSpan();
        var complete = text[..(text.LastIndexOf('\n') + 1)];
        var pending = new List<TlsKeyJournalEntry>();
        var open = new HashSet<TlsKeyJournalEntry>();
        foreach (var range in complete.Split('\n'))
        {
            if (!TryParseLine(complete[range], out var mark, out var entry))
            {
                continue;
            }

            if (mark == PreparedMark)
            {
                if (open.Add(entry))
                {
                    pending.Add(entry);
                }
            }
            else if (open.Remove(entry))
            {
                pending.Remove(entry);
            }
        }

        return pending;
    }

    /// <summary>
    /// <paramref name="directory"/>'deki sahipsiz günlükleri işler: bırakılmamış her girdi <paramref name="deleteKey"/>'e
    /// verilir, sonra dosya silinir. Silinen anahtar sayısını (temsilcinin true döndüğü girdiler) döndürür.
    /// </summary>
    /// <remarks>
    /// Sahipsiz günlük: adındaki PID'li süreç yoktur (<paramref name="processStartTicks"/> null döner) ya da başlangıcı
    /// farklıdır. Temsilci istisna fırlatırsa (ör. erişim reddi) süreç canlı sayılır. Bu sürecin günlüğüne
    /// (<paramref name="currentProcessId"/>, <paramref name="currentStartTicks"/>) hiç dokunulmaz. Adı biçime uymayan
    /// dosya, okunamayan ya da başka bir tanıtıcının açık tuttuğu günlük atlanır; dizin yoksa ya da okunamazsa 0 döner.
    /// </remarks>
    internal static int RemoveOrphans(
        string directory, Func<int, long?> processStartTicks, int currentProcessId, long currentStartTicks,
        Func<TlsKeyJournalEntry, bool> deleteKey)
    {
        string[] files;
        try
        {
            files = Directory.GetFiles(directory, "*" + Extension);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // DirectoryNotFoundException de IOException'dır.
            return 0;
        }

        var deleted = 0;
        foreach (var path in files)
        {
            if (TryParseFileName(Path.GetFileName(path), out var processId, out var startTicks)
                && !(processId == currentProcessId && startTicks == currentStartTicks)
                && !IsAlive(processId, startTicks, processStartTicks))
            {
                deleted += RemoveOrphan(path, deleteKey);
            }
        }

        return deleted;
    }

    /// <summary>Hazırlama satırı yazar; satır kurala uymazsa ya da yazılamazsa false (hata yutulur).</summary>
    internal bool RecordPrepared(TlsKeyJournalEntry entry) => Append(PreparedMark, entry);

    /// <summary>Bırakma satırı yazar; satır kurala uymazsa ya da yazılamazsa false (hata yutulur).</summary>
    internal bool RecordReleased(TlsKeyJournalEntry entry) => Append(ReleasedMark, entry);

    private static bool IsValid(ReadOnlySpan<char> value, SearchValues<char> allowed) =>
        value.Length is >= 1 and <= MaxFieldLength && !value.ContainsAnyExcept(allowed);

    private static bool IsAlive(int processId, long startTicks, Func<int, long?> processStartTicks)
    {
        try
        {
            return processStartTicks(processId) == startTicks;
        }
        catch (Exception)
        {
            // Okunamayan süreç canlı sayılır: belirsizlik anahtar sildirmez (Karar 7).
            return true;
        }
    }

    private static int RemoveOrphan(string path, Func<TlsKeyJournalEntry, bool> deleteKey)
    {
        FileStream stream;
        IReadOnlyList<TlsKeyJournalEntry> pending;
        try
        {
            // Okuma ve yazma paylaşılmaz: aynı anda başlayan ikinci bir temizlik ya da dosyayı tutan başka bir süreç varsa
            // günlük atlanır. Silme paylaşılır: dosya, anahtarlar silindikten sonra bu tanıtıcı açıkken silinir.
            stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Delete);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return 0;
        }

        using (stream)
        {
            try
            {
                pending = ReadPending(stream);
            }
            catch (IOException)
            {
                return 0;
            }

            var deleted = 0;
            foreach (var entry in pending)
            {
                if (deleteKey(entry))
                {
                    deleted++;
                }
            }

            try
            {
                File.Delete(path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Dosya kalırsa sonraki temizlik onu yeniden işler; silinen anahtarlar için Exists false döner.
            }

            return deleted;
        }
    }

    private bool Append(char mark, TlsKeyJournalEntry entry)
    {
        if (FormatLine(mark, entry) is not { } line)
        {
            return false;
        }

        var bytes = Utf8.GetBytes(line);
        lock (_lock)
        {
            try
            {
                Directory.CreateDirectory(DirectoryPath);
                using var stream = new FileStream(FilePath, FileMode.Append, FileAccess.Write, FileShare.Read);
                stream.Write(bytes);
                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
            {
                // Günlük en iyi çabadır: yazılamaması TLS hazırlığını ve bırakmayı durdurmaz (Karar 6).
                return false;
            }
        }
    }
}

/// <summary>Günlükteki bir anahtarın yeri: sağlayıcı adı, makine anahtarı mı ve anahtar adı.</summary>
internal readonly record struct TlsKeyJournalEntry(string Provider, bool MachineKey, string Name);
