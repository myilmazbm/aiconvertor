namespace AiConvertor.Gateway.Routing;

/// <summary>Rota eşleşmesinin sonucu: bulundu, yol yok (404) ya da yol var ama metot yok (405).</summary>
internal enum RouteMatchStatus
{
    Found,
    NotFound,
    MethodNotAllowed,
}

/// <summary>
/// <see cref="RouteTable{T}.Match"/> sonucu. Yapı olduğu için eşleşme bellek ayırmaz. <see cref="Allow"/> yalnız
/// <see cref="RouteMatchStatus.MethodNotAllowed"/> sonucunda doludur.
/// </summary>
internal readonly struct RouteMatch<T> where T : class
{
    private RouteMatch(RouteMatchStatus status, T? value, string? allow)
    {
        Status = status;
        Value = value;
        Allow = allow;
    }

    public RouteMatchStatus Status { get; }

    public T? Value { get; }

    /// <summary>405 yanıtının Allow başlığı: ordinal sıralı, tekrarsız, ", " ile birleştirilmiş metotlar.</summary>
    public string? Allow { get; }

    internal static RouteMatch<T> NotFound => new(RouteMatchStatus.NotFound, null, null);

    internal static RouteMatch<T> Found(T value) => new(RouteMatchStatus.Found, value, null);

    internal static RouteMatch<T> MethodNotAllowed(string allow) =>
        new(RouteMatchStatus.MethodNotAllowed, null, allow);
}
