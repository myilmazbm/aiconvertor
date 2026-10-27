using System.Globalization;
using Microsoft.AspNetCore.Components;

namespace AiConvertor.Console.Components.Shared;

/// <summary>
/// Sınırlı sayfa yenilemesi (T-M8-10 Tasarım 3): JS olmadan bekleyen bir sonucu kendiliğinden yeniler. Deneme sayısı
/// sorgunun <c>n</c> parametresidir; yoksa ya da pozitif bir tam sayı değilse 1'dir.
/// <list type="bullet">
/// <item><c>n &lt; Max</c> iken başlığa <c>&lt;meta http-equiv="refresh" content="{Seconds};url={Target}?n={n+1}"&gt;</c>
/// ve <c>refresh.auto</c> metni yazılır.</item>
/// <item><c>n ≥ Max</c> iken yenileme yazılmaz; <c>refresh.manual</c> metni ve sayacı sıfırlayan bağlantı
/// (<see cref="Target"/>) görünür.</item>
/// </list>
/// Satır içi stil ve JS yoktur. Kullanan sayfa bileşeni yalnız sonuç beklenirken render eder.
/// </summary>
public partial class RefreshMeta
{
    /// <summary>Deneme sayısının sorgu parametresi.</summary>
    internal const string AttemptParameter = "n";

    /// <summary>İki yenileme arasındaki saniye (varsayılan 2).</summary>
    [Parameter]
    public int Seconds { get; set; } = 2;

    /// <summary>En çok deneme sayısı; <c>n</c> bu değere ulaşınca yenileme durur.</summary>
    [Parameter]
    [EditorRequired]
    public int Max { get; set; }

    /// <summary>Yenilenen konsol yolu, sorgusuz (ör. <c>/console/environments/dev/revisions/3</c>); kaçışlıdır.</summary>
    [Parameter]
    [EditorRequired]
    public string Target { get; set; } = "";

    [SupplyParameterFromQuery(Name = AttemptParameter)]
    private string? Attempt { get; set; }

    private string? Content => Refresh(Seconds, Max, Target, ReadAttempt(Attempt));

    /// <summary>Sorgudaki deneme sayısı: pozitif ondalık tam sayı; yoksa ya da geçersizse 1.</summary>
    internal static int ReadAttempt(string? value) =>
        int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var attempt) && attempt > 0
            ? attempt
            : 1;

    /// <summary>
    /// Meta yenilemenin <c>content</c> değeri (ör. <c>2;url=/console/x?n=2</c>); <paramref name="attempt"/>
    /// <paramref name="max"/>'a ulaştıysa null.
    /// </summary>
    internal static string? Refresh(int seconds, int max, string target, int attempt) =>
        attempt < max
            ? string.Create(CultureInfo.InvariantCulture, $"{seconds};url={target}?{AttemptParameter}={attempt + 1}")
            : null;

    // Hedef sayfanın sabit yoludur. Yine de konsol dışı bir adres ya da sorgu taşıyan yol yenilemeyi açık yönlendirmeye
    // ya da bozuk adrese çevirirdi; programlama hatası olarak reddedilir.
    protected override void OnParametersSet()
    {
        ArgumentOutOfRangeException.ThrowIfNegative(Seconds);
        ArgumentOutOfRangeException.ThrowIfLessThan(Max, 1);
        if (!Target.StartsWith("/console", StringComparison.Ordinal) || Target.AsSpan().IndexOfAny('?', '#', ';') >= 0)
        {
            throw new ArgumentException("The refresh target must be a console path without a query.", nameof(Target));
        }
    }
}
