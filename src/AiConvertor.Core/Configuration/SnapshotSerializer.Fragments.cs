using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;

namespace AiConvertor.Core.Configuration;

// Snapshot parçaları (docs/snapshot-bicimi.md "Parçalar"): ortam, proxy, hata şablonu sözlüğü ve global politika
// listesi. Kontrol düzlemi bunları ayrı saklar ve dağıtımda snapshot'a birleştirir. Okuma kuralları snapshot'la
// aynıdır; sürüm denetimi yoktur ve yollar parçanın kökünden başlar.
public static partial class SnapshotSerializer
{
    // Parça, snapshot'a gömüldüğünde de 32 kapsayıcılık sınırı içinde kalmalıdır: sınır, parçanın snapshot'ta
    // üstünde kalan kapsayıcılar kadar düşülür. Ortam, şablonlar ve politikalar kök nesnenin doğrudan alanıdır;
    // proxy ayrıca proxies dizisinin öğesidir.
    private const int EnvironmentMaxDepth = MaxDepth - 1;
    private const int ProxyMaxDepth = MaxDepth - 2;
    private const int ErrorTemplatesMaxDepth = MaxDepth - 1;
    private const int PoliciesMaxDepth = MaxDepth - 1;

    private const string RootNotArrayMessage = "The document root must be a JSON array.";

    /// <summary>
    /// Ortam parçasını (<c>environment</c> nesnesi) okur. Başarısızlıkta <paramref name="error"/> ilk hatayı taşır;
    /// hata mesajı girdideki değeri içermez.
    /// </summary>
    public static bool TryDeserializeEnvironment(
        ReadOnlySpan<byte> utf8Json,
        [NotNullWhen(true)] out EnvironmentDefinition? environment,
        [NotNullWhen(false)] out ConfigError? error) =>
        TryDeserializeFragment(utf8Json, EnvironmentMaxDepth, arrayRoot: false,
            SnapshotJsonContext.Default.EnvironmentDefinition, static value => value,
            static value => FindNullInEnvironment(value, RootPath), out environment, out error);

    /// <summary>Proxy parçasını (<c>proxies</c> listesinin bir öğesi) okur.</summary>
    public static bool TryDeserializeProxy(
        ReadOnlySpan<byte> utf8Json,
        [NotNullWhen(true)] out ApiProxy? proxy,
        [NotNullWhen(false)] out ConfigError? error) =>
        TryDeserializeFragment(utf8Json, ProxyMaxDepth, arrayRoot: false, SnapshotJsonContext.Default.ApiProxy,
            static value => value, static value => FindNullInProxy(value, RootPath), out proxy, out error);

    /// <summary>
    /// Hata şablonu sözlüğünü (kökteki <c>error_templates</c> nesnesi) okur. Sonuç, snapshot'taki gibi ordinal anahtar
    /// sıralı ve salt okunurdur.
    /// </summary>
    public static bool TryDeserializeErrorTemplates(
        ReadOnlySpan<byte> utf8Json,
        [NotNullWhen(true)] out IReadOnlyDictionary<string, ErrorTemplate>? templates,
        [NotNullWhen(false)] out ConfigError? error) =>
        TryDeserializeFragment(utf8Json, ErrorTemplatesMaxDepth, arrayRoot: false,
            SnapshotJsonContext.Default.IReadOnlyDictionaryStringErrorTemplate,
            static value => OrdinalDictionary.Copy(value),
            static value => FindNull(value, RootPath, SnapshotValidator.IsTemplateKey), out templates, out error);

    /// <summary>Global politika listesini (kökteki <c>policies</c> dizisi) okur.</summary>
    public static bool TryDeserializePolicies(
        ReadOnlySpan<byte> utf8Json,
        [NotNullWhen(true)] out IReadOnlyList<PolicyDefinition>? policies,
        [NotNullWhen(false)] out ConfigError? error) =>
        TryDeserializeFragment(utf8Json, PoliciesMaxDepth, arrayRoot: true,
            SnapshotJsonContext.Default.IReadOnlyListPolicyDefinition, static value => value,
            static value => FindNull(value, RootPath), out policies, out error);

    /// <summary>Ortam parçasını, <see cref="Serialize"/> çıktısındaki baytlarla aynı biçimde yazar.</summary>
    public static byte[] SerializeEnvironment(EnvironmentDefinition environment)
    {
        ArgumentNullException.ThrowIfNull(environment);
        return JsonSerializer.SerializeToUtf8Bytes(environment, SnapshotJsonContext.Default.EnvironmentDefinition);
    }

    /// <summary>Proxy parçasını, <see cref="Serialize"/> çıktısındaki baytlarla aynı biçimde yazar.</summary>
    public static byte[] SerializeProxy(ApiProxy proxy)
    {
        ArgumentNullException.ThrowIfNull(proxy);
        return JsonSerializer.SerializeToUtf8Bytes(proxy, SnapshotJsonContext.Default.ApiProxy);
    }

    /// <summary>
    /// Hata şablonu sözlüğünü ordinal anahtar sırasıyla, <see cref="Serialize"/> çıktısındaki baytlarla aynı biçimde
    /// yazar; çıktı girdideki anahtar sırasından bağımsızdır.
    /// </summary>
    public static byte[] SerializeErrorTemplates(IReadOnlyDictionary<string, ErrorTemplate> templates)
    {
        ArgumentNullException.ThrowIfNull(templates);
        return JsonSerializer.SerializeToUtf8Bytes(
            OrdinalDictionary.Copy(templates), SnapshotJsonContext.Default.IReadOnlyDictionaryStringErrorTemplate);
    }

    /// <summary>Global politika listesini, <see cref="Serialize"/> çıktısındaki baytlarla aynı biçimde yazar.</summary>
    public static byte[] SerializePolicies(IReadOnlyList<PolicyDefinition> policies)
    {
        ArgumentNullException.ThrowIfNull(policies);
        return JsonSerializer.SerializeToUtf8Bytes(policies, SnapshotJsonContext.Default.IReadOnlyListPolicyDefinition);
    }

    // Snapshot okumasının adımları, sürüm denetimi olmadan: BOM, sözdizimi taraması (parçanın derinlik sınırıyla), kök
    // tipi, şemaya göre okuma, null öğe araması. normalize, null aramasından önce uygulanır (sözlüklerin ordinal sırası).
    private static bool TryDeserializeFragment<T>(
        ReadOnlySpan<byte> utf8Json,
        int maxDepth,
        bool arrayRoot,
        JsonTypeInfo<T> typeInfo,
        Func<T, T> normalize,
        Func<T, string?> findNullElement,
        [NotNullWhen(true)] out T? value,
        [NotNullWhen(false)] out ConfigError? error)
        where T : class
    {
        value = null;
        if (utf8Json.StartsWith(Utf8Bom))
        {
            utf8Json = utf8Json[Utf8Bom.Length..];
        }

        error = ScanSyntax(utf8Json, maxDepth, out var scan);
        if (error is not null)
        {
            return false;
        }

        if (scan.Root != (arrayRoot ? JsonTokenType.StartArray : JsonTokenType.StartObject))
        {
            error = RootTypeError(arrayRoot);
            return false;
        }

        T? result;
        try
        {
            result = JsonSerializer.Deserialize(utf8Json, typeInfo);
        }
        catch (JsonException ex)
        {
            // ex.Message girdideki değeri içerebilir; yalnız yol taşınır.
            error = new ConfigError(ex.Path ?? RootPath, ConfigErrorCodes.InvalidJson, SchemaMismatchMessage);
            return false;
        }

        if (result is null)
        {
            error = RootTypeError(arrayRoot);
            return false;
        }

        // RespectNullableAnnotations koleksiyon öğelerini ve sözlük değerlerini kapsamaz; null öğeler burada yakalanır.
        result = normalize(result);
        var nullElementPath = findNullElement(result);
        if (nullElementPath is not null)
        {
            error = new ConfigError(nullElementPath, ConfigErrorCodes.InvalidJson, NullElementMessage);
            return false;
        }

        value = result;
        return true;
    }

    private static ConfigError RootTypeError(bool arrayRoot) =>
        new(RootPath, ConfigErrorCodes.InvalidJson, arrayRoot ? RootNotArrayMessage : RootNotObjectMessage);
}
