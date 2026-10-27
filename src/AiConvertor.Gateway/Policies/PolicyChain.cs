using AiConvertor.Spi.Policies;

namespace AiConvertor.Gateway.Policies;

/// <summary>Politikanın uygulandığı seviye (FR-4.2).</summary>
internal enum PolicyLevel
{
    Proxy = 0,
    Endpoint = 1,
}

/// <summary>Kullanım yeri başına kurulmuş bir politika örneği ve zincirdeki konumunu belirleyen bilgiler.</summary>
/// <param name="Policy">Fabrikanın kurduğu örnek.</param>
/// <param name="Id">Snapshot'taki politika kimliği; global başvuruda başvurulan kimliktir.</param>
/// <param name="Type">Politika türü.</param>
/// <param name="Category">Fabrikanın kategorisi.</param>
/// <param name="Level">Politikanın uygulandığı seviye.</param>
/// <param name="ReadsRequestBody">Fabrika istek gövdesine erişim bildirmiş mi.</param>
internal sealed record CompiledPolicy(
    IPolicy Policy, string Id, string Type, PolicyCategory Category, PolicyLevel Level, bool ReadsRequestBody);

/// <summary>
/// Kanonik kategori sırası (FR-4.2): istekte güvenlik → trafik → doğrulama → dönüşüm, yanıtta dönüşüm → maskeleme.
/// Tablo docs/politikalar.md "Derleme" bölümündedir.
/// </summary>
internal static class PolicyCategoryOrder
{
    /// <summary>Tablodaki kategori sayısı; sıralar 0 ile <c>Count - 1</c> arasındadır.</summary>
    internal const int Count = 5;

    public static bool IsKnown(PolicyCategory category) => RankOrNegative(category) >= 0;

    /// <exception cref="ArgumentOutOfRangeException">Kategori tabloda yok.</exception>
    public static int Rank(PolicyCategory category)
    {
        var rank = RankOrNegative(category);
        return rank >= 0
            ? rank
            : throw new ArgumentOutOfRangeException(nameof(category), "Policy category is not in the order table.");
    }

    // Enum'un sayısal değeri yalnız kimliktir (T-M2-01); sıra buradan okunur, yeni kategori tabloya açıkça girer.
    private static int RankOrNegative(PolicyCategory category) => category switch
    {
        PolicyCategory.Security => 0,
        PolicyCategory.Traffic => 1,
        PolicyCategory.Validation => 2,
        PolicyCategory.Transformation => 3,
        PolicyCategory.Masking => 4,
        _ => -1,
    };
}

/// <summary>
/// Bir rotanın derlenmiş politika zinciri. Değişmezdir; diziler istek yolunda indeksle gezilir ve değiştirilmez.
/// </summary>
internal sealed class PolicyChain
{
    private PolicyChain(CompiledPolicy[] request, CompiledPolicy[] backendRequest, CompiledPolicy[] response,
        bool readsRequestBody, PolicyResponseHooks hooks)
    {
        Request = request;
        BackendRequest = backendRequest;
        Response = response;
        ReadsRequestBody = readsRequestBody;
        HasResponseHooks = (hooks & PolicyResponseHooks.Response) != 0;
        HasErrorResponseHooks = (hooks & PolicyResponseHooks.ErrorResponse) != 0;
    }

    /// <summary>Politikasız rotaların paylaştığı boş zincir.</summary>
    public static PolicyChain Empty { get; } = new([], [], [], false, PolicyResponseHooks.None);

    public bool IsEmpty => Request.Length == 0;

    /// <summary>İstek aşamasının sırası.</summary>
    public CompiledPolicy[] Request { get; }

    /// <summary>
    /// Backend isteği aşamasının sırası (3M-3): <see cref="Request"/>'in, tipi
    /// <see cref="IPolicy.OnBackendRequestAsync"/>'i geçersiz kılan politikaları, aynı sırayla. Varsayılan kanca başlığa
    /// dokunmadığı için kalanlar aşamada çağrılmaz ve onlardan sonra yönetilen başlık denetimi yapılmaz.
    /// </summary>
    public CompiledPolicy[] BackendRequest { get; }

    /// <summary>Yanıt aşamasının sırası.</summary>
    public CompiledPolicy[] Response { get; }

    /// <summary>Zincirdeki bir politika istek gövdesine erişim bildirmiş mi.</summary>
    public bool ReadsRequestBody { get; }

    /// <summary>
    /// Zincirdeki bir politikanın tipi <see cref="IPolicy.OnResponseAsync"/>'i geçersiz kılar mı. False ise yanıt aşaması
    /// (ve hata kancasız zincirde backend hata aşaması) atlanır: varsayılan kanca yanıta dokunmaz (3M-3).
    /// </summary>
    public bool HasResponseHooks { get; }

    /// <summary>
    /// Zincirdeki bir politikanın tipi <see cref="IPolicy.OnErrorResponseAsync"/>'i geçersiz kılar mı. False ise Gateway
    /// hata yanıtında hata aşaması kurulmaz: varsayılan köprü kaynak Gateway iken hiçbir şey yapmaz.
    /// </summary>
    public bool HasErrorResponseHooks { get; }

    /// <summary>
    /// Seviye listelerini kanonik sıraya dizer. Request: kategori sırası, aynı kategoride proxy sonra endpoint;
    /// Response: kategori sırası, aynı kategoride endpoint sonra proxy. Her durumda seviye listesindeki sıra korunur.
    /// İki liste de boşsa <see cref="Empty"/> döner.
    /// </summary>
    public static PolicyChain Create(
        IReadOnlyList<CompiledPolicy> proxyLevel, IReadOnlyList<CompiledPolicy> endpointLevel)
    {
        ArgumentNullException.ThrowIfNull(proxyLevel);
        ArgumentNullException.ThrowIfNull(endpointLevel);
        var count = proxyLevel.Count + endpointLevel.Count;
        if (count == 0)
        {
            return Empty;
        }

        // Kategori başına kova geçişi kararlıdır: aynı kategori ve seviyedeki politikalar liste sırasını korur.
        var request = new CompiledPolicy[count];
        var response = new CompiledPolicy[count];
        int requestCount = 0, responseCount = 0;
        for (var rank = 0; rank < PolicyCategoryOrder.Count; rank++)
        {
            Append(proxyLevel, rank, request, ref requestCount);
            Append(endpointLevel, rank, request, ref requestCount);
            Append(endpointLevel, rank, response, ref responseCount);
            Append(proxyLevel, rank, response, ref responseCount);
        }

        var readsRequestBody = false;
        var hooks = PolicyResponseHooks.None;
        var backendRequest = new List<CompiledPolicy>(count);
        foreach (var policy in request)
        {
            readsRequestBody |= policy.ReadsRequestBody;
            var overridden = PolicyCompiler.GetOverriddenResponseHooks(policy.Policy);
            hooks |= overridden;
            if ((overridden & PolicyResponseHooks.BackendRequest) != 0)
            {
                backendRequest.Add(policy);
            }
        }

        return new PolicyChain(request, [.. backendRequest], response, readsRequestBody, hooks);
    }

    private static void Append(IReadOnlyList<CompiledPolicy> level, int rank, CompiledPolicy[] target, ref int count)
    {
        for (var i = 0; i < level.Count; i++)
        {
            if (PolicyCategoryOrder.Rank(level[i].Category) == rank)
            {
                target[count++] = level[i];
            }
        }
    }
}
