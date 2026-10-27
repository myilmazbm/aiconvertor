namespace AiConvertor.Api.Contracts.Errors;

/// <summary>
/// Yalnız yönetim API'sinin ürettiği alan hata kodları: problem gövdesindeki <c>errors[].code</c> değerleri
/// (K-015 netleştirmesi, M-9). Diğer alan kodları <c>AiConvertor.Core.Configuration.ConfigErrorCodes</c>'tadır; iki
/// küme kesişmez ve hiçbiri ERR kodu değildir. Anlamları docs/hata-kodlari.md "Yapılandırma doğrulama kodları"
/// tablosundadır. Kullanan kod dizeyi yinelemez, bu sabitleri kullanır.
/// </summary>
public static class ManagementErrorCodes
{
    /// <summary>API tanımı ayrıştırılamıyor ya da OpenAPI/Swagger şemasına uymuyor (ERR-804).</summary>
    public const string InvalidOpenApi = "invalid_openapi";

    /// <summary>YAML belgesi çapa ya da alias içeriyor (ERR-804).</summary>
    public const string UnsupportedYamlAnchor = "unsupported_yaml_anchor";

    /// <summary>API tanımında hiç operasyon yok (ERR-804).</summary>
    public const string NoOperations = "no_operations";

    /// <summary>Hedef URL'si API tanımından türetilemedi ve istekte verilmedi (ERR-804).</summary>
    public const string MissingTarget = "missing_target";

    /// <summary>Rollback hedefindeki bir proxy'nin taslağı artık yok (ERR-801).</summary>
    public const string UnknownProxy = "unknown_proxy";

    /// <summary>Onay isteyen işlemin gövdesinde <c>confirm</c> <c>true</c> değil (ERR-602; ör. proxy key yenileme).</summary>
    public const string ConfirmationRequired = "confirmation_required";

    /// <summary>Silinmek istenen revizyon ortamın etkin revizyonu (ERR-609; <c>route.revision</c>).</summary>
    public const string RevisionActive = "revision_active";

    /// <summary>Silinmek istenen revizyon "asla silme" (<c>keep</c>) işaretli (ERR-609; <c>route.revision</c>).</summary>
    public const string RevisionKept = "revision_kept";

    /// <summary>Tüm kodlar.</summary>
    public static IReadOnlyList<string> All { get; } =
    [
        InvalidOpenApi, UnsupportedYamlAnchor, NoOperations, MissingTarget, UnknownProxy, ConfirmationRequired,
        RevisionActive, RevisionKept,
    ];
}
