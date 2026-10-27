namespace AiConvertor.Api.Contracts.Common;

// Enum benzeri alanlar sözleşmede dizedir (C# enum değil): istemciler bilinmeyen değerleri yok sayar ve aynı ana
// sürümde yeni değer eklemek kırıcı değildir (docs/yonetim-api.md "Uyumluluk"). Karşılaştırmalar ordinal yapılır.

/// <summary>Yönetim rolleri; <c>admin</c> ⊇ <c>operator</c> ⊇ <c>viewer</c>.</summary>
public static class ManagementRoles
{
    public const string Admin = "admin";

    public const string Operator = "operator";

    public const string Viewer = "viewer";

    /// <summary>Tüm roller, yetkisi en yüksekten en düşüğe.</summary>
    public static IReadOnlyList<string> All { get; } = [Admin, Operator, Viewer];
}

/// <summary>Token türleri: API token'ı ya da girişle açılan oturum token'ı.</summary>
public static class TokenKinds
{
    public const string Api = "api";

    public const string Session = "session";
}

/// <summary>Değişken kapsamları: global ya da ortama özel.</summary>
public static class VariableScopes
{
    public const string Global = "global";

    public const string Environment = "environment";
}

/// <summary>Dağıtım eylemleri.</summary>
public static class DeploymentActions
{
    public const string Deploy = "deploy";

    public const string Undeploy = "undeploy";

    public const string Redeploy = "redeploy";

    public const string Rollback = "rollback";

    /// <summary>Tüm eylemler.</summary>
    public static IReadOnlyList<string> All { get; } = [Deploy, Undeploy, Redeploy, Rollback];
}
