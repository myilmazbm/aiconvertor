namespace AiConvertor.Agent;

/// <summary>
/// Agent'ın <c>Agent</c> yapılandırma bölümü geçersiz (fail-closed; docs/senkron-protokolu.md "Ajan: yapılandırma ve
/// yerel durum"). Mesaj yalnız ilgili anahtarı ve kuralı anar; yapılandırılan değeri, özellikle kayıt token'ını,
/// içermez. İç istisna taşınmaz: BCL istisnalarının mesajı değeri içerebilir.
/// </summary>
public sealed class AgentConfigurationException : Exception
{
    internal AgentConfigurationException(string message)
        : base(message)
    {
    }
}
