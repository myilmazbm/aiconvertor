namespace AiConvertor.Core.Outbound;

/// <summary>Outbound Guard'ın bir adresi neden reddettiği.</summary>
public enum OutboundBlockReason
{
    /// <summary>Meta, loopback, link-local ya da çoklu yayın adresi; kural listeleri bunu açamaz.</summary>
    AlwaysBlocked,

    /// <summary>Adres ortamın engel listesinde.</summary>
    Denied,

    /// <summary>İzin listesi tanımlı ve adres onda yok.</summary>
    NotAllowed,
}

/// <summary>Bir adres denetiminin sonucu. <see cref="Allowed"/> false ise <see cref="Reason"/> doludur.</summary>
public readonly record struct OutboundDecision(bool Allowed, OutboundBlockReason? Reason);
