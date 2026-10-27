namespace AiConvertor.ControlPlane.Security;

/// <summary>
/// İç CA'nın bir sertifika isteğini reddetmesi. <see cref="Code"/> makine kodudur (ör. <see cref="CsrInvalid"/>); mesaj
/// sabittir ve isteğin içeriğini taşımaz.
/// </summary>
internal sealed class InternalCaException : Exception
{
    /// <summary>CSR boyut sınırını aşıyor, imzası doğrulanamıyor ya da açık anahtarı ECDSA P-256 değil.</summary>
    internal const string CsrInvalid = "csr_invalid";

    internal const string CsrInvalidMessage = "The certificate signing request is invalid.";

    internal InternalCaException(string code, string message)
        : base(message)
    {
        Code = code;
    }

    /// <summary>Ret kodu.</summary>
    public string Code { get; }
}
