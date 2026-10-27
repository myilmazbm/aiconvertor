using System.Text.Json;

namespace AiConvertor.Api.Contracts.Audit;

// Audit araması (FR-11.6): satırlar sıra numarası azalan (en yeni önce) döner. Satırların eylemleri ve details içerikleri
// docs/yonetim-api.md "Audit eylemleri"ndedir; secret taşımazlar.

/// <summary><c>GET /v1/audit</c> yanıtı.</summary>
public sealed record AuditList
{
    public required IReadOnlyList<AuditItem> Items { get; init; }
}

/// <summary>Bir audit satırı.</summary>
public sealed record AuditItem
{
    /// <summary>Sıra numarası; <c>before</c> sayfalaması bu değerle yapılır.</summary>
    public required long Seq { get; init; }

    /// <summary>Satırın yazıldığı an (UTC, mikro saniye hassasiyeti).</summary>
    public required DateTimeOffset At { get; init; }

    /// <summary>Eylemi yapan (ör. <c>user:admin</c>, <c>token:&lt;id&gt;</c>, <c>system</c>).</summary>
    public required string Actor { get; init; }

    public required string Action { get; init; }

    public required string Target { get; init; }

    /// <summary>Eyleme özgü ayrıntı: her zaman JSON nesnesidir (boşsa <c>{}</c>).</summary>
    public required JsonElement Details { get; init; }
}
