namespace AiConvertor.Core.Platform;

/// <summary>
/// .NET'in yerel saat dilimi ofsetini sistemin (libc) yerel saat ofsetiyle karşılaştırır (M5c planı saat dilimi uyarısı).
/// İkisi ayrışırsa .NET'in yerel saati (ör. log zaman damgaları) sistem araçlarınınkinden farklıdır. Uyarıyı Host yazar;
/// Core log yazmaz.
/// </summary>
public static class TimeZoneConsistency
{
    /// <summary>
    /// Linux'ta <paramref name="utcNow"/> anındaki iki ofset farklıysa ikisini taşıyan bir
    /// <see cref="TimeZoneMismatch"/>, eşitse null döner. Windows'ta, Linux dışındaki sistemlerde ve sistem ofseti
    /// okunamazsa null döner; istisna fırlamaz.
    /// </summary>
    public static TimeZoneMismatch? Check(DateTimeOffset utcNow)
    {
        if (!OperatingSystem.IsLinux() || !UnixNative.TryGetSystemUtcOffset(utcNow, out var system))
        {
            return null;
        }

        var dotNet = TimeZoneInfo.Local.GetUtcOffset(utcNow);
        return dotNet == system ? null : new TimeZoneMismatch(dotNet, system);
    }
}

/// <summary>.NET ile sistemin ayrışan yerel saat ofsetleri.</summary>
/// <param name="DotNetOffset"><see cref="TimeZoneInfo.Local"/>'in ofseti.</param>
/// <param name="SystemOffset">libc'nin (<c>localtime_r</c>) ofseti.</param>
public sealed record TimeZoneMismatch(TimeSpan DotNetOffset, TimeSpan SystemOffset);
