using AiConvertor.Core.Configuration;
using AiConvertor.Gateway.Upstreams;

namespace AiConvertor.Gateway.Forwarding;

/// <summary>
/// Proxy'nin derlenmiş hata işleme koşulu (FR-2.9, <c>error_handling</c>): koşula uyan backend yanıtında yanıt aşaması
/// yerine hata aşaması çalışır (docs/politikalar.md "Hata aşaması"). Derlemede proxy başına bir kez kurulur ve
/// değişmezdir. Hata yanıtı 400–599 aralığındadır (<see cref="AiConvertor.Spi.Policies.PolicyErrorResponse"/>):
/// standart dışı 600+ durum hiçbir tipte koşula uymaz ve yanıt aşamasına girer. Kodlar <see cref="StatusCodeSet"/>'tedir.
/// </summary>
internal sealed class ErrorCondition
{
    private const int MinStatus = 400;
    private const int MaxStatus = 599;

    private readonly StatusCodeSet _statuses;

    private ErrorCondition(StatusCodeSet statuses) => _statuses = statuses;

    /// <summary><c>error_handling</c> yok: hiçbir yanıt koşula uymaz ve backend yanıtlarında 1.0 davranışı sürer.</summary>
    public static ErrorCondition None { get; } = new(default);

    /// <summary><c>default</c> tipi: durumu 400–599 olan yanıt.</summary>
    public static ErrorCondition AtLeast400 { get; } = new(StatusCodeSet.Range(MinStatus, MaxStatus));

    /// <summary>
    /// Doğrulanmış ayarı derler: null → <see cref="None"/>, <c>default</c> → <see cref="AtLeast400"/>,
    /// <c>status_list</c> → listedeki durumlar.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">Tip tanımsız ya da bir durum 400–599 dışında.</exception>
    public static ErrorCondition Create(ErrorHandlingSettings? settings)
    {
        switch (settings?.Type)
        {
            case null:
                return None;
            case ErrorHandlingType.Default:
                return AtLeast400;
            case ErrorHandlingType.StatusList:
                foreach (var status in settings.Statuses)
                {
                    // Doğrulayıcı aralığı garanti eder; buraya ulaşmak iki kural arasında ayrışma demektir.
                    ArgumentOutOfRangeException.ThrowIfLessThan(status, MinStatus, nameof(settings));
                    ArgumentOutOfRangeException.ThrowIfGreaterThan(status, MaxStatus, nameof(settings));
                }

                return new ErrorCondition(StatusCodeSet.Create(settings.Statuses));
            default:
                throw new ArgumentOutOfRangeException(nameof(settings), "Error handling type is not defined.");
        }
    }

    /// <summary>Yanıt durumu koşula uyuyor mu; ayırma yapmaz.</summary>
    public bool Matches(int status) => _statuses.Contains(status);
}
