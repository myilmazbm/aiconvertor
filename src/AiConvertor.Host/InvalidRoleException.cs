namespace AiConvertor.Host;

/// <summary>
/// <c>role</c> yapılandırması geçersiz ya da o rol henüz desteklenmiyor. Uygulama kurulurken fırlatılır; süreç mesajı
/// stderr'e yazar ve 2 koduyla çıkar.
/// </summary>
internal sealed class InvalidRoleException : Exception
{
    public InvalidRoleException(string message)
        : base(message)
    {
    }
}
