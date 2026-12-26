using System.Collections.Frozen;
using System.Globalization;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.ControlPlane.Configuration;
using AiConvertor.ControlPlane.Http;
using AiConvertor.Core.Configuration;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Http;

namespace AiConvertor.ControlPlane.Deployment;

/// <summary>
/// Revizyon snapshot'ının dışa aktarımı (<c>GET /v1/environments/{environment}/revisions/{revision}/snapshot</c>,
/// <c>admin</c>; docs/yonetim-api.md "Etkin dağıtım ve revizyon geçmişi", K-025). Gövde, revizyon içeriğinin
/// <see cref="SnapshotSerializer"/> ile kanonik JSON'udur; <c>variables</c> değerleri fail-closed, proxy key özetleri
/// daima maskelenir (<see cref="Mask"/>). <c>${…}</c> başvuruları çözülmez. Okuma olduğu için audit yazılmaz; ETag yoktur.
/// Aynı anda tek dışa aktarım üretilir (<see cref="ActiveRevisionGate"/>).
/// </summary>
internal sealed class RevisionSnapshotExport(
    IConfigStore store,
    EnvironmentRevisions revisions,
    RevisionCodec codec,
    VariableStore variables,
    ActiveRevisionGate gate)
{
    /// <summary>Gösterilmeyen değerin yerine yazılan metin.</summary>
    internal const string MaskedValue = "***";

    private const string EnvironmentKey = "environment";
    private const string RevisionKey = "revision";

    /// <summary>Snapshot alanının dışa aktarım kararı (K-025).</summary>
    internal enum ExportDecision
    {
        /// <summary>Değer olduğu gibi yazılır; alan secret taşımaz (çözülmemiş <c>${…}</c> başvurusu olabilir).</summary>
        Plain,

        /// <summary>Değer <see cref="Mask"/> kuralıyla yazılır.</summary>
        Masked,
    }

    /// <summary>
    /// <see cref="ConfigSnapshot"/> ağacındaki serileştirilen her alanın kararı. Anahtar "<c>TipAdı.ÖzellikAdı</c>"dır
    /// (CLR adları, ör. <c>ConfigSnapshot.Variables</c>, <c>ApiProxy.Endpoints</c>). Snapshot'a alan ekleyen görev buraya
    /// karar yazar; tabloda olmayan alan sözleşme testini düşürür. <see cref="ExportDecision.Masked"/> alanların her biri
    /// <see cref="Mask"/>'te işlenir.
    /// </summary>
    /// <remarks>
    /// Tablo elle yazılır; her alan bir kez gözden geçirilmiştir. Snapshot'ta değişken yalnız <c>client_route.hosts</c>
    /// öğelerinde, politika config'lerinin dize değerlerinde, hedef URL'lerinde ve <c>connection.redirect_origins</c>
    /// öğelerinde çözülür. Başvurular bu alanlardan, keystore <c>private_key</c>'inden ve
    /// <c>sticky_session.signing_key</c>'den toplanır; değer yalnız <c>variables</c>'ta durur. Öteki alanlar çözülmemiş
    /// metindir. Ekleme biçimi yinelenen anahtarı tip ilklendirmesinde reddeder.
    /// </remarks>
    internal static readonly FrozenDictionary<string, ExportDecision> FieldDecisions =
        new Dictionary<string, ExportDecision>(StringComparer.Ordinal)
        {
            { "ConfigSnapshot.SchemaVersion", ExportDecision.Plain },
            { "ConfigSnapshot.Revision", ExportDecision.Plain },
            { "ConfigSnapshot.Environment", ExportDecision.Plain },

            // Revizyonun andığı değişkenlerin değerleri; secret olanlar dahil düz metindir. Adlar açık kalır.
            { "ConfigSnapshot.Variables", ExportDecision.Masked },
            { "ConfigSnapshot.Policies", ExportDecision.Plain },
            { "ConfigSnapshot.ErrorTemplates", ExportDecision.Plain },
            { "ConfigSnapshot.Proxies", ExportDecision.Plain },

            { "EnvironmentDefinition.Name", ExportDecision.Plain },
            { "EnvironmentDefinition.Type", ExportDecision.Plain },
            { "EnvironmentDefinition.ProtocolFamily", ExportDecision.Plain },
            { "EnvironmentDefinition.TrustedProxies", ExportDecision.Plain },
            { "EnvironmentDefinition.ForwardedHeader", ExportDecision.Plain },
            { "EnvironmentDefinition.TrustedForwardedHosts", ExportDecision.Plain },
            { "EnvironmentDefinition.Outbound", ExportDecision.Plain },
            { "EnvironmentDefinition.Tls", ExportDecision.Plain },

            // Sertifikalar genel bilgidir. private_key yalnız şekli zorlanmış bir ${AD} başvurusudur; değeri Variables'ta
            // maskelenir.
            { "TlsSettings.Keystores", ExportDecision.Plain },
            { "TlsSettings.Truststores", ExportDecision.Plain },
            { "TlsSettings.ServerCertificate", ExportDecision.Plain },
            { "TlsSettings.ClientCertificateMode", ExportDecision.Plain },
            { "KeystoreSettings.CertificateChain", ExportDecision.Plain },
            { "KeystoreSettings.PrivateKey", ExportDecision.Plain },

            { "OutboundSettings.Allow", ExportDecision.Plain },
            { "OutboundSettings.Deny", ExportDecision.Plain },

            { "PolicyDefinition.Id", ExportDecision.Plain },
            { "PolicyDefinition.Type", ExportDecision.Plain },
            { "PolicyDefinition.Config", ExportDecision.Plain }, // çözülmemiş metin; secret yalnız değişkenle verilir
            { "PolicyDefinition.Condition", ExportDecision.Plain },

            // K-043: koşul değeri çözülmemiş metindir ve secret karşılaştırmak için kullanılmaz.
            { "ConditionSettings.All", ExportDecision.Plain },
            { "ConditionSettings.Any", ExportDecision.Plain },
            { "ConditionSettings.Not", ExportDecision.Plain },
            { "ConditionSettings.Source", ExportDecision.Plain },
            { "ConditionSettings.Operator", ExportDecision.Plain },
            { "ConditionSettings.Name", ExportDecision.Plain },
            { "ConditionSettings.Pointer", ExportDecision.Plain },
            { "ConditionSettings.Value", ExportDecision.Plain },
            { "ConditionSettings.Values", ExportDecision.Plain },
            { "ConditionSettings.Pattern", ExportDecision.Plain },
            { "ConditionSettings.IgnoreCase", ExportDecision.Plain },
            { "ConditionSettings.Days", ExportDecision.Plain },
            { "ConditionSettings.From", ExportDecision.Plain },
            { "ConditionSettings.To", ExportDecision.Plain },
            { "ConditionSettings.TimeZone", ExportDecision.Plain },

            // Şablon gövdesinde değişken çözülmez; metin taslak API'sinden de okunur.
            { "ErrorTemplate.ContentType", ExportDecision.Plain },
            { "ErrorTemplate.Body", ExportDecision.Plain },

            { "ApiProxy.Id", ExportDecision.Plain },
            { "ApiProxy.Name", ExportDecision.Plain },
            { "ApiProxy.Metadata", ExportDecision.Plain },
            { "ApiProxy.Type", ExportDecision.Plain },
            { "ApiProxy.BasePath", ExportDecision.Plain },
            { "ApiProxy.ClientRoute", ExportDecision.Plain },
            { "ApiProxy.RawPath", ExportDecision.Plain },
            { "ApiProxy.TimeoutSecondsJson", ExportDecision.Plain },
            { "ApiProxy.DeadlineSeconds", ExportDecision.Plain },
            { "ApiProxy.Endpoints", ExportDecision.Plain },
            { "ApiProxy.Upstream", ExportDecision.Plain },
            { "ApiProxy.Policies", ExportDecision.Plain },
            { "ApiProxy.GlobalPolicies", ExportDecision.Plain },
            { "ApiProxy.DisabledPolicies", ExportDecision.Plain },
            { "ApiProxy.ErrorTemplates", ExportDecision.Plain },
            { "ApiProxy.ErrorHandling", ExportDecision.Plain },
            { "ApiProxy.ProxyKey", ExportDecision.Plain },

            // K-034: client_id kimliktir ve trafik loglarında da görünür. Özet çevrimdışı tahmin denemesine malzeme olur;
            // dışa aktarılmaz.
            { "ProxyKeySettings.ClientId", ExportDecision.Plain },
            { "ProxyKeySettings.SecretHash", ExportDecision.Masked },

            // FR-1.4: görünen meta veri; secret taşımaz ve taslak API'sinden de okunur.
            { "ProxyMetadata.Description", ExportDecision.Plain },
            { "ProxyMetadata.Categories", ExportDecision.Plain },
            { "ProxyMetadata.Usage", ExportDecision.Plain },
            { "ProxyMetadata.Sharing", ExportDecision.Plain },

            // K-040: host çözülmemiş metindir (${AD}); başlık değeri bir rota ölçütüdür, secret değildir.
            { "ClientRouteSettings.Paths", ExportDecision.Plain },
            { "ClientRouteSettings.Hosts", ExportDecision.Plain },
            { "ClientRouteSettings.Headers", ExportDecision.Plain },
            { "RouteHeaderMatch.Name", ExportDecision.Plain },
            { "RouteHeaderMatch.Value", ExportDecision.Plain },

            { "ApiEndpoint.Path", ExportDecision.Plain },
            { "ApiEndpoint.Match", ExportDecision.Plain },
            { "ApiEndpoint.Methods", ExportDecision.Plain },
            { "ApiEndpoint.TimeoutSeconds", ExportDecision.Plain },
            { "ApiEndpoint.Policies", ExportDecision.Plain },
            { "ApiEndpoint.GlobalPolicies", ExportDecision.Plain },
            { "ApiEndpoint.Soap", ExportDecision.Plain },

            { "SoapEndpointSettings.Operations", ExportDecision.Plain },
            { "SoapOperation.Name", ExportDecision.Plain },
            { "SoapOperation.Action", ExportDecision.Plain },
            { "SoapOperation.Element", ExportDecision.Plain },

            { "Upstream.LoadBalancing", ExportDecision.Plain },
            { "Upstream.Targets", ExportDecision.Plain },
            { "Upstream.MaxConcurrentRequests", ExportDecision.Plain },
            { "Upstream.HealthCheck", ExportDecision.Plain },
            { "Upstream.CircuitBreaker", ExportDecision.Plain },
            { "Upstream.Retry", ExportDecision.Plain },
            { "Upstream.Connection", ExportDecision.Plain },
            { "Upstream.StickySession", ExportDecision.Plain },
            { "Upstream.QueryEncoding", ExportDecision.Plain },

            // Çözülmemiş metin; çözülmüş URL'de userinfo doğrulamada reddedilir (invalid_url).
            { "Target.Url", ExportDecision.Plain },
            { "Target.WeightJson", ExportDecision.Plain },
            { "Target.Type", ExportDecision.Plain },

            { "HealthCheckSettings.Active", ExportDecision.Plain },
            { "HealthCheckSettings.Passive", ExportDecision.Plain },

            { "ActiveHealthCheckSettings.Path", ExportDecision.Plain },
            { "ActiveHealthCheckSettings.IntervalSeconds", ExportDecision.Plain },
            { "ActiveHealthCheckSettings.TimeoutSeconds", ExportDecision.Plain },
            { "ActiveHealthCheckSettings.UnhealthyThreshold", ExportDecision.Plain },
            { "ActiveHealthCheckSettings.HealthyThreshold", ExportDecision.Plain },

            { "PassiveHealthCheckSettings.FailureThreshold", ExportDecision.Plain },
            { "PassiveHealthCheckSettings.ReactivationSeconds", ExportDecision.Plain },

            { "CircuitBreakerSettings.WindowSeconds", ExportDecision.Plain },
            { "CircuitBreakerSettings.ThresholdType", ExportDecision.Plain },
            { "CircuitBreakerSettings.Threshold", ExportDecision.Plain },
            { "CircuitBreakerSettings.SleepSeconds", ExportDecision.Plain },
            { "CircuitBreakerSettings.HalfOpen", ExportDecision.Plain },
            { "CircuitBreakerSettings.FailureStatuses", ExportDecision.Plain },

            { "RetrySettings.Count", ExportDecision.Plain },
            { "RetrySettings.Backoff", ExportDecision.Plain },
            { "RetrySettings.DelayMs", ExportDecision.Plain },
            { "RetrySettings.Multiplier", ExportDecision.Plain },
            { "RetrySettings.MaxDelayMs", ExportDecision.Plain },
            { "RetrySettings.OnTimeout", ExportDecision.Plain },
            { "RetrySettings.Statuses", ExportDecision.Plain },
            { "RetrySettings.BudgetPercent", ExportDecision.Plain },

            { "ConnectionSettings.ConnectTimeoutSeconds", ExportDecision.Plain },
            { "ConnectionSettings.Pool", ExportDecision.Plain },
            { "ConnectionSettings.MaxRedirects", ExportDecision.Plain },
            { "ConnectionSettings.HttpVersion", ExportDecision.Plain },
            { "ConnectionSettings.Truststore", ExportDecision.Plain },
            { "ConnectionSettings.ClientCertificate", ExportDecision.Plain }, // keystore'un adı
            { "ConnectionSettings.RedirectPreserveMethod", ExportDecision.Plain },
            { "ConnectionSettings.RedirectOrigins", ExportDecision.Plain }, // çözülmemiş metin
            { "ConnectionSettings.MaxConnections", ExportDecision.Plain },
            { "ConnectionSettings.PoolWaitTimeoutMs", ExportDecision.Plain },
            { "ConnectionSettings.StreamIdleTimeoutSeconds", ExportDecision.Plain },

            { "StickySessionSettings.Type", ExportDecision.Plain },
            { "StickySessionSettings.CookieName", ExportDecision.Plain },
            { "StickySessionSettings.TtlSeconds", ExportDecision.Plain },
            { "StickySessionSettings.SigningKey", ExportDecision.Plain }, // private_key gibi yalnız ${AD} başvurusu

            { "ErrorHandlingSettings.Type", ExportDecision.Plain },
            { "ErrorHandlingSettings.Statuses", ExportDecision.Plain },
            { "ErrorHandlingSettings.Condition", ExportDecision.Plain },
        }.ToFrozenDictionary(StringComparer.Ordinal);

    /// <summary>
    /// Sıra: ortam yoksa 404 ERR-603; revizyon ondalık tam sayı değilse, bu enkarnasyonun [<c>first_revision</c>,
    /// etkin] aralığında değilse ya da kaydı yoksa 404 ERR-603; çözülemeyen içerik 500 ERR-600.
    /// </summary>
    internal async Task ExportAsync(HttpContext context)
    {
        var environment = context.Request.RouteValues[EnvironmentKey] is string { Length: > 0 } name
            ? name
            : throw new ManagementProblemException(ManagementErrors.NotFound);

        // Yol değeri yuvadan önce denetlenir; olmayan ortamın yanıtı da aynı 404'tür, denetimin yeri görünmez.
        if (!long.TryParse(context.Request.RouteValues[RevisionKey] as string, NumberStyles.None,
                CultureInfo.InvariantCulture, out var revision))
        {
            throw new ManagementProblemException(ManagementErrors.NotFound);
        }

        var ct = context.RequestAborted;
        byte[] body;
        await gate.EnterAsync(ct);
        try
        {
            body = await ReadSnapshotAsync(environment, revision, ct);
        }
        finally
        {
            // Yanıt yazımı yuvanın dışındadır: yavaş istemci yuvayı tutamaz.
            gate.Release();
        }

        await ResourceResponses.WriteAsync(context, StatusCodes.Status200OK, null, body);
    }

    // Maskeli snapshot'ın baytları; yuva sahibi çağırır. Ayrı metottur: çözülmüş snapshot bu metodun yerelidir ve yanıt
    // yazılırken bellekte tutulmaz.
    private async Task<byte[]> ReadSnapshotAsync(string environment, long revision, CancellationToken ct)
    {
        ConfigSnapshot snapshot;
        IReadOnlyDictionary<string, EffectiveVariable> current;
        await using (var read = await store.BeginAsync(StoreAccess.Read, ct))
        {
            await DeploymentService.EnsureEnvironmentAsync(read, environment, ct);
            var first = await revisions.GetFirstRevisionAsync(read, environment, ct);
            var active = await revisions.GetActiveAsync(read, environment, ct);
            if (first is null || active == 0 || revision < first || revision > active)
            {
                throw new ManagementProblemException(ManagementErrors.NotFound);
            }

            var record = await read.GetRevisionRecordAsync(environment, revision, ct)
                ?? throw new ManagementProblemException(ManagementErrors.NotFound);
            snapshot = codec.Decode(environment, revision, record.Content);

            // Bugünkü durum aynı okuma işleminden gelir; secret zarfları çözülmez.
            current = await variables.ReadEffectiveAsync(read, environment, snapshot.Variables.Keys, ct);
        }

        return SnapshotSerializer.Serialize(Mask(snapshot, current));
    }

    /// <summary>
    /// Değişken değeri yalnız değişken bugün etkin kapsamda tanımlı ve secret değilse ve bugünkü değeri revizyondakine
    /// ordinal eşitse açık kalır; aksi halde <see cref="MaskedValue"/> olur. Snapshot dağıtım anındaki secret bayrağını
    /// taşımaz ve bayrak güncellemede değişebilir; bu yüzden bayrağı çevrilmiş ya da silinip düz olarak yeniden
    /// oluşturulmuş değişkenin eski (secret) değeri görünmez. Proxy key'in <c>secret_hash</c>'i daima
    /// <see cref="MaskedValue"/> olur; <c>client_id</c> açık kalır.
    /// </summary>
    internal static ConfigSnapshot Mask(ConfigSnapshot snapshot, IReadOnlyDictionary<string, EffectiveVariable> current)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(current);
        var masked = new Dictionary<string, string>(snapshot.Variables.Count, StringComparer.Ordinal);
        foreach (var (name, value) in snapshot.Variables)
        {
            var visible = current.TryGetValue(name, out var variable)
                && !variable.Secret
                && string.Equals(variable.PlainValue, value, StringComparison.Ordinal);
            masked.Add(name, visible ? value : MaskedValue);
        }

        // Proxy key taşımayan proxy aynı örnek kalır; taşımayan snapshot'ın listesi de değişmez.
        var proxies = snapshot.Proxies;
        if (proxies.Any(proxy => proxy.ProxyKey is not null))
        {
            proxies = [.. proxies.Select(proxy => proxy.ProxyKey is { } key
                ? proxy with { ProxyKey = key with { SecretHash = MaskedValue } }
                : proxy)];
        }

        return snapshot with { Variables = masked, Proxies = proxies };
    }
}
