namespace AiConvertor.Spi.Policies;

/// <summary>Hata aşamasındaki yanıtın tanımı; <see cref="IPolicy.OnErrorResponseAsync"/>'e verilir (FR-4.2 Hata Hattı).</summary>
/// <remarks>
/// Denetim init erişimcilerindedir; mesajlar sabittir ve girilen değeri içermez. Varsayılan <see cref="object.ToString"/>
/// yalnız tip adını döndürür.
/// </remarks>
public sealed class PolicyErrorResponse
{
    private readonly int _status;
    private readonly string? _code;
    private readonly PolicyErrorSource _source;

    /// <summary>Hata yanıtının durum kodu; 400–599.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Değer 400–599 dışında.</exception>
    public required int Status
    {
        get => _status;
        init
        {
            if (value is < 400 or > 599)
            {
                throw new ArgumentOutOfRangeException(nameof(Status), "Status must be between 400 and 599.");
            }

            _status = value;
        }
    }

    /// <summary>
    /// Gateway hata kodu (<c>ERR-</c> ve üç ASCII rakam). Kaynak <see cref="PolicyErrorSource.Gateway"/> iken doludur,
    /// <see cref="PolicyErrorSource.Backend"/> iken null'dır.
    /// </summary>
    /// <exception cref="ArgumentException">Değer null değil ve <c>ERR-</c> ile üç ASCII rakam değil.</exception>
    public string? Code
    {
        get => _code;
        init
        {
            if (value is not null && !IsErrorCode(value))
            {
                throw new ArgumentException("Code must be null or 'ERR-' followed by three ASCII digits.", nameof(Code));
            }

            _code = value;
        }
    }

    /// <summary>Hata yanıtının kaynağı.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Değer tanımlı bir <see cref="PolicyErrorSource"/> değil.</exception>
    public required PolicyErrorSource Source
    {
        get => _source;
        init
        {
            if (value is not (PolicyErrorSource.Gateway or PolicyErrorSource.Backend))
            {
                throw new ArgumentOutOfRangeException(nameof(Source), "Source must be a defined PolicyErrorSource value.");
            }

            _source = value;
        }
    }

    private static bool IsErrorCode(string code) =>
        code.Length == 7
        && code.StartsWith("ERR-", StringComparison.Ordinal)
        && char.IsAsciiDigit(code[4])
        && char.IsAsciiDigit(code[5])
        && char.IsAsciiDigit(code[6]);
}

/// <summary>Hata aşamasındaki yanıtın kaynağı.</summary>
public enum PolicyErrorSource
{
    /// <summary>Rota bulunduktan sonra Gateway'in ürettiği hata yanıtı; <see cref="PolicyErrorResponse.Code"/> doludur.</summary>
    Gateway = 0,

    /// <summary>
    /// Proxy'nin hata işleme koşuluna (FR-2.9) uyan backend yanıtı; <see cref="PolicyErrorResponse.Code"/> null'dır.
    /// </summary>
    Backend = 1,
}
