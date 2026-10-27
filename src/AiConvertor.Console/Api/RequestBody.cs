using System.Buffers;
using System.Collections;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using AiConvertor.Api.Contracts;
using AiConvertor.Api.Contracts.Common;

namespace AiConvertor.Console.Api;

/// <summary>
/// Bir <c>/v1</c> istek gövdesinin sınırı (T-M8-DZ-11 Tasarım 3): gövdenin en büyük UTF-8 bayt sayısı ve bir dizenin en
/// büyük karakter sayısı. Uç başına adlandırılmış sınırlar yalnız buradadır (8M4-4, pK-4); değerler kontrol düzleminin de
/// kullandığı <see cref="ManagementRequestLimits"/>'tendir. Sayfalar serbest sınır kurmaz.
/// </summary>
/// <param name="MaxBodyBytes">Gövdenin en büyük UTF-8 bayt sayısı.</param>
/// <param name="MaxStringLength">Gövdedeki bir dizenin en büyük karakter sayısı.</param>
internal readonly record struct RequestBodyLimit(int MaxBodyBytes, int MaxStringLength)
{
    /// <summary>Ucun varsayılan sınırı: gövde ve dize <see cref="ManagementRequestLimits.DefaultBodyBytes"/>.</summary>
    internal static RequestBodyLimit Default { get; } =
        new RequestBodyLimit(ManagementRequestLimits.DefaultBodyBytes, ManagementRequestLimits.DefaultBodyBytes);

    /// <summary>
    /// Giriş (<c>POST /v1/auth/login</c>): gövde ve dize <see cref="ManagementRequestLimits.LoginBodyBytes"/>. Sunucu bu
    /// sınırı aşan gövdeyi 413 ile reddeder; konsol onu göndermez.
    /// </summary>
    internal static RequestBodyLimit Login { get; } =
        new RequestBodyLimit(ManagementRequestLimits.LoginBodyBytes, ManagementRequestLimits.LoginBodyBytes);

    /// <summary>
    /// İçe aktarma (<c>POST /v1/proxies/import</c>): gövde <see cref="ManagementRequestLimits.ImportBodyBytes"/>, dize
    /// <see cref="ManagementRequestLimits.ImportContentBytes"/>; daha uzun içerik sunucuda 422 alırdı.
    /// </summary>
    internal static RequestBodyLimit Import { get; } =
        new RequestBodyLimit(ManagementRequestLimits.ImportBodyBytes, ManagementRequestLimits.ImportContentBytes);

    /// <summary>
    /// Test isteği (<c>POST …/test-requests</c>): gövde <see cref="ManagementRequestLimits.DefaultBodyBytes"/>, dize
    /// <see cref="ManagementRequestLimits.TestRequestBodyBytes"/> (alanların en uzunu gövdedir).
    /// </summary>
    internal static RequestBodyLimit TestRequest { get; } =
        new RequestBodyLimit(ManagementRequestLimits.DefaultBodyBytes, ManagementRequestLimits.TestRequestBodyBytes);
}

/// <summary>
/// Konsolun <c>/v1</c> JSON gövdelerinin yazıcısı (T-M8-DZ-11 Tasarım 1, 3, 5; K-037 (b)). Gövde
/// <see cref="ManagementJsonContext.Default"/>'un ayarlarıyla ve <see cref="JavaScriptEncoder.UnsafeRelaxedJsonEscaping"/>
/// ile yazılır: ASCII dışı harfler ve HTML'e duyarlı karakterler kaçışlanmaz. Tırnak, ters bölü, <c>\b</c>, <c>\t</c>,
/// <c>\n</c>, <c>\f</c>, <c>\r</c> kısa kaçıştır; öteki denetim karakterleri, U+2028 ve U+2029 uzun kaçıştır. Kodlayıcının
/// izin vermediği öteki karakterler (ör. Unicode'da tanımsız kod noktası) de uzun kaçıştır; BMP dışı karakter iki uzun
/// kaçıştır. Kısa kaçış 2, uzun kaçış 6 bayttır: kodlama bir dizeyi en çok 6 katına büyütür (8M4-3).
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>Sınır sırayla uygulanır ve red null'dur: (a) her dize <see cref="RequestBodyLimit.MaxStringLength"/> karakteri
/// aşmaz; (b) dizelerin kaçışlı UTF-8 uzunluklarının toplamı <see cref="RequestBodyLimit.MaxBodyBytes"/>'ı aşmaz; (c)
/// yazılan gövde <see cref="RequestBodyLimit.MaxBodyBytes"/>'ı aşmaz. (a) ve (b) gövdeyi yazmadan önce uygulanır: kaçış
/// bir dizeyi 6 katına büyütür ve serileştirici kaçış ile UTF-8 dönüşümü için dizenin boyuyla orantılı tampon kiralar.</item>
/// <item>Kodlayıcının çıktısı yalnız <see cref="ManagementApiClient"/>'te <c>/v1</c> isteğine gider; sayfaya yazılmaz
/// (Architecture.Tests <c>ConsoleUsageTests</c> (k)).</item>
/// </list>
/// </remarks>
internal static class RequestBody
{
    // Kaçışlı uzunluğun ölçüldüğü yığın tamponu (karakter). En uzun kaçış (BMP dışı karakter) 12 karakterdir.
    private const int EncodeBufferChars = 1_024;

    // ManagementJsonContext.Default ile aynı en büyük derinlik.
    private const int MaxDepth = 32;

    private static readonly JavaScriptEncoder Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping;

    // ClientHolder emsali: ayarlar Default'tan kopyalanır, böylece iki bağlam ayrışmaz; yalnız kodlayıcı değişir.
    private static readonly ManagementJsonContext RequestJson =
        new(new JsonSerializerOptions(ManagementJsonContext.Default.Options) { Encoder = Encoder });

    private static readonly JsonWriterOptions WriterOptions = new() { Encoder = Encoder, MaxDepth = MaxDepth };

    /// <summary>
    /// Gövdeyi istek kodlayıcısıyla yazar. <paramref name="typeInfo"/> <see cref="ManagementJsonContext.Default"/>'tan
    /// gelir; gövde aynı tipin istek bağlamındaki bilgisiyle yazılır.
    /// </summary>
    /// <returns>Gövdenin UTF-8 baytları; (a), (b) ya da (c) aşılırsa null.</returns>
    /// <exception cref="ArgumentException">Tip bilgisi <see cref="ManagementJsonContext.Default"/>'tan değil.</exception>
    /// <exception cref="InvalidOperationException">Gövdede gezilemeyen bir tip var (ör. sözlük).</exception>
    internal static byte[]? Serialize<TBody>(TBody body, JsonTypeInfo<TBody> typeInfo, RequestBodyLimit limit)
    {
        ArgumentNullException.ThrowIfNull(typeInfo);
        if (!ReferenceEquals(typeInfo.Options, ManagementJsonContext.Default.Options))
        {
            throw new ArgumentException("Request bodies are written with ManagementJsonContext.Default.",
                nameof(typeInfo));
        }

        var requestInfo = (JsonTypeInfo<TBody>)RequestJson.Options.GetTypeInfo(typeof(TBody));
        if (StringBytes(body, requestInfo, limit) < 0)
        {
            return null;
        }

        var bytes = JsonSerializer.SerializeToUtf8Bytes(body, requestInfo);
        return bytes.Length > limit.MaxBodyBytes ? null : bytes;
    }

    /// <summary>
    /// Alanları bu sırayla dize olarak taşıyan nesne gövdesi (ör. <c>{"name":…,"type":…}</c>); sınır
    /// <see cref="Serialize{TBody}"/>'daki gibidir.
    /// </summary>
    /// <returns>Gövdenin UTF-8 baytları; (a), (b) ya da (c) aşılırsa null.</returns>
    internal static byte[]? SerializeFields(IReadOnlyList<(string Name, string Value)> fields, RequestBodyLimit limit)
    {
        ArgumentNullException.ThrowIfNull(fields);
        var remaining = limit.MaxBodyBytes;
        foreach (var (name, value) in fields)
        {
            ArgumentNullException.ThrowIfNull(name, nameof(fields));
            ArgumentNullException.ThrowIfNull(value, nameof(fields));
            if (!Fits(value, limit, ref remaining))
            {
                return null;
            }
        }

        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, WriterOptions))
        {
            writer.WriteStartObject();
            foreach (var (name, value) in fields)
            {
                writer.WriteString(name, value);
            }

            writer.WriteEndObject();
        }

        return buffer.WrittenCount > limit.MaxBodyBytes ? null : buffer.WrittenSpan.ToArray();
    }

    /// <summary>
    /// (a) ve (b): <paramref name="value"/>'daki dizelerin istek kodlayıcısıyla kaçışlı UTF-8 bayt toplamı (tırnaklar
    /// hariç). Dizeler <paramref name="typeInfo"/> ile gezilir: nesnenin özellikleri, dizinin öğeleri; yalın değerlerden
    /// null, <see cref="string"/>, <see cref="bool"/>, <see cref="int"/>, <see cref="long"/> ve dize listesi
    /// (<c>StrictStringListConverter</c>). Bir dize <see cref="RequestBodyLimit.MaxStringLength"/>'i ya da toplam
    /// <see cref="RequestBodyLimit.MaxBodyBytes"/>'ı aşınca ölçüm durur.
    /// </summary>
    /// <returns>Toplam; sınır aşılırsa -1.</returns>
    /// <exception cref="InvalidOperationException">
    /// Öteki tip (ör. sözlük, <see cref="JsonElement"/>, <c>byte[]</c>): gövdenin dizeleri ölçülemez; geliştirme hatasıdır.
    /// </exception>
    internal static int StringBytes(object? value, JsonTypeInfo typeInfo, RequestBodyLimit limit)
    {
        ArgumentNullException.ThrowIfNull(typeInfo);
        var remaining = limit.MaxBodyBytes;
        return Fits(value, typeInfo, limit, ref remaining, depth: 0) ? limit.MaxBodyBytes - remaining : -1;
    }

    /// <summary>
    /// Dizenin istek kodlayıcısıyla kaçışlı UTF-8 bayt sayısı (tırnaklar hariç). Ölçüm 1 024 karakterlik yığın tamponunda,
    /// tampon tampon yapılır; dize kopyalanmaz. Karakter sayısı <paramref name="budget"/>'i aşan dize kodlanmadan
    /// reddedilir: her karakter en az bir bayttır.
    /// </summary>
    /// <returns>Bayt sayısı; <paramref name="budget"/>'i aşarsa -1.</returns>
    internal static int EscapedUtf8Length(ReadOnlySpan<char> value, int budget)
    {
        if (value.Length > budget)
        {
            return -1;
        }

        Span<char> buffer = stackalloc char[EncodeBufferChars];
        var total = 0;
        while (true)
        {
            var status = Encoder.Encode(value, buffer, out var consumed, out var written, isFinalBlock: true);
            // Tampon vekil çifti bölmez: kodlayıcı yalnız tam karakterleri tüketir ve BMP dışı karakteri kaçışlar.
            total += Encoding.UTF8.GetByteCount(buffer[..written]);
            if (total > budget)
            {
                return -1;
            }

            value = value[consumed..];
            if (status == OperationStatus.Done)
            {
                return total;
            }

            if (status != OperationStatus.DestinationTooSmall || consumed == 0)
            {
                throw new InvalidOperationException("The request encoder made no progress.");
            }
        }
    }

    private static bool Fits(object? value, JsonTypeInfo typeInfo, RequestBodyLimit limit, ref int remaining, int depth)
    {
        if (depth > MaxDepth)
        {
            throw new InvalidOperationException("The request body is deeper than the serializer allows.");
        }

        switch (typeInfo.Kind)
        {
            case JsonTypeInfoKind.None:
                return FitsValue(value, typeInfo.Type, limit, ref remaining);
            case JsonTypeInfoKind.Object:
                if (value is not null)
                {
                    foreach (var property in typeInfo.Properties)
                    {
                        var get = property.Get ?? throw new InvalidOperationException(
                            "The property " + property.Name + " of " + typeInfo.Type.Name + " has no getter.");
                        if (!Fits(get(value), typeInfo.Options.GetTypeInfo(property.PropertyType), limit, ref remaining,
                                depth + 1))
                        {
                            return false;
                        }
                    }
                }

                return true;
            case JsonTypeInfoKind.Enumerable when typeInfo.ElementType is { } elementType:
                if (value is not null)
                {
                    var elementInfo = typeInfo.Options.GetTypeInfo(elementType);
                    foreach (var item in (IEnumerable)value)
                    {
                        if (!Fits(item, elementInfo, limit, ref remaining, depth + 1))
                        {
                            return false;
                        }
                    }
                }

                return true;
            default:
                throw Unsupported(typeInfo.Type);
        }
    }

    // Yalın değer: tip değerden bağımsız denetlenir; null bir sözlük ya da JsonElement de reddedilir.
    private static bool FitsValue(object? value, Type type, RequestBodyLimit limit, ref int remaining)
    {
        var underlying = Nullable.GetUnderlyingType(type) ?? type;
        if (underlying == typeof(string))
        {
            return value is null || Fits((string)value, limit, ref remaining);
        }

        if (underlying == typeof(bool) || underlying == typeof(int) || underlying == typeof(long))
        {
            return true;
        }

        if (!typeof(IEnumerable<string>).IsAssignableFrom(underlying))
        {
            throw Unsupported(type);
        }

        if (value is IEnumerable<string> items)
        {
            foreach (var item in items)
            {
                if (item is not null && !Fits(item, limit, ref remaining))
                {
                    return false;
                }
            }
        }

        return true;
    }

    private static bool Fits(string value, RequestBodyLimit limit, ref int remaining)
    {
        if (value.Length > limit.MaxStringLength)
        {
            return false;
        }

        var bytes = EscapedUtf8Length(value, remaining);
        if (bytes < 0)
        {
            return false;
        }

        remaining -= bytes;
        return true;
    }

    private static InvalidOperationException Unsupported(Type type) =>
        new("The request body type " + type.Name + " cannot be measured; only objects, lists, strings, booleans and "
            + "integers are supported.");
}
