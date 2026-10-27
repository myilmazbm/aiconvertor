using AiConvertor.Api.Contracts.Common;

namespace AiConvertor.ControlPlane.Access;

/// <summary>
/// Yönetim rolleri, yetkisi artan sırayla: <c>admin</c> ⊇ <c>operator</c> ⊇ <c>viewer</c> (docs/yonetim-api.md
/// "Erişim"). Sözleşmedeki adlar <see cref="ManagementRoles"/>'tadır.
/// </summary>
internal enum ManagementRole
{
    Viewer = 1,
    Operator = 2,
    Admin = 3,
}

/// <summary>Rol adlarının ordinal ayrıştırması ve yazımı.</summary>
internal static class ManagementRoleNames
{
    /// <summary>Adı ayrıştırır; büyük/küçük harf duyarlıdır, bilinmeyen ad false döner.</summary>
    public static bool TryParse(string? name, out ManagementRole role)
    {
        role = name switch
        {
            ManagementRoles.Admin => ManagementRole.Admin,
            ManagementRoles.Operator => ManagementRole.Operator,
            ManagementRoles.Viewer => ManagementRole.Viewer,
            _ => default,
        };
        return role != default;
    }

    public static string Name(this ManagementRole role) => role switch
    {
        ManagementRole.Admin => ManagementRoles.Admin,
        ManagementRole.Operator => ManagementRoles.Operator,
        ManagementRole.Viewer => ManagementRoles.Viewer,
        _ => throw new ArgumentOutOfRangeException(nameof(role)),
    };
}
