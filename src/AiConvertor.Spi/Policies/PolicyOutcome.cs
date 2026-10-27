using System.Collections.ObjectModel;
using AiConvertor.Core.Errors;
using AiConvertor.Core.Http;

namespace AiConvertor.Spi.Policies;

/// <summary><see cref="IPolicy.OnRequestAsync"/> sonucu: devam ya da hata tanımı ve yanıt başlıklarıyla ret.</summary>
public sealed class PolicyOutcome
{
    private const int MaxHeaderNameLength = 256;
    private const int MaxHeaderValueLength = 8192;

    private PolicyOutcome(ErrorDefinition? error, ReadOnlyCollection<KeyValuePair<string, string>> headers)
    {
        Error = error;
        Headers = headers;
    }

    /// <summary>Devam sonucu; her erişimde aynı örnektir.</summary>
    public static PolicyOutcome Continue { get; } = new(null, ReadOnlyCollection<KeyValuePair<string, string>>.Empty);

    /// <summary>Sonuç ret mi.</summary>
    public bool IsRejected => Error is not null;

    /// <summary>Ret yanıtının hata tanımı; devamda null.</summary>
    public ErrorDefinition? Error { get; }

    /// <summary>Ret yanıtına eklenecek başlıklar, verilen sırayla. Hangi adların yok sayılacağına Gateway karar verir.</summary>
    public IReadOnlyList<KeyValuePair<string, string>> Headers { get; }

    /// <summary>Ret sonucu kurar. Başlıklar kopyalanır; çağıranın listesi sonradan değişse de sonuç değişmez.</summary>
    /// <param name="error">Kodu <c>ERR-</c> ve 3 ASCII rakam, durumu 400–599 olan hata tanımı.</param>
    /// <param name="headers">
    /// Adı 1–256 karakterlik RFC 9110 token'ı; değeri null olmayan, en çok 8192 karakterlik, yalnız HTAB ve 0x20–0x7E
    /// içeren başlıklar. Null boş liste demektir.
    /// </param>
    /// <exception cref="ArgumentNullException"><paramref name="error"/> null.</exception>
    /// <exception cref="ArgumentException">Hata kodu ya da bir başlık geçersiz.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Hata durumu 400–599 dışında.</exception>
    public static PolicyOutcome Reject(ErrorDefinition error, IReadOnlyList<KeyValuePair<string, string>>? headers = null)
    {
        // İstisna mesajları sabittir: politika girdisi (ör. istemci başlığı) mesaj yoluyla loga taşınmaz.
        ArgumentNullException.ThrowIfNull(error);
        if (!IsErrorCode(error.Code))
        {
            throw new ArgumentException("Error code must be 'ERR-' followed by three ASCII digits.", nameof(error));
        }

        if (error.Status is < 400 or > 599)
        {
            throw new ArgumentOutOfRangeException(nameof(error), "Error status must be between 400 and 599.");
        }

        if (headers is null || headers.Count == 0)
        {
            return new PolicyOutcome(error, ReadOnlyCollection<KeyValuePair<string, string>>.Empty);
        }

        var copy = new KeyValuePair<string, string>[headers.Count];
        for (var i = 0; i < copy.Length; i++)
        {
            var (name, value) = headers[i];
            if (name is null || name.Length > MaxHeaderNameLength || !HttpGrammar.IsToken(name))
            {
                throw new ArgumentException("Header name must be an RFC 9110 token of 1 to 256 characters.", nameof(headers));
            }

            if (value is null || value.Length > MaxHeaderValueLength || !HttpGrammar.IsFieldValue(value))
            {
                throw new ArgumentException(
                    "Header value must be non-null, at most 8192 characters, and contain only HTAB or 0x20-0x7E.",
                    nameof(headers));
            }

            copy[i] = new KeyValuePair<string, string>(name, value);
        }

        return new PolicyOutcome(error, new ReadOnlyCollection<KeyValuePair<string, string>>(copy));
    }

    private static bool IsErrorCode(string? code) =>
        code is { Length: 7 }
        && code.StartsWith("ERR-", StringComparison.Ordinal)
        && char.IsAsciiDigit(code[4])
        && char.IsAsciiDigit(code[5])
        && char.IsAsciiDigit(code[6]);
}
