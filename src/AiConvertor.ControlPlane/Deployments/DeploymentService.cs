using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using AiConvertor.Api.Contracts.Common;
using AiConvertor.Api.Contracts.Deployments;
using AiConvertor.Api.Contracts.Errors;
using AiConvertor.Api.Contracts.Problems;
using AiConvertor.ControlPlane.Audit;
using AiConvertor.ControlPlane.Configuration;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Hosting;
using AiConvertor.ControlPlane.Http;
using AiConvertor.ControlPlane.Proxies;
using AiConvertor.ControlPlane.Sync;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Security;
using AiConvertor.Storage;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Deployment;

/// <summary>
/// Yeni snapshot'taki bir proxy: içeriği, dağıtılan taslak sürümü ve dağıtım zamanının bu işlemde yenilenip
/// yenilenmediği (deploy'un hedefi ve rollback'in bütün proxy'leri yenilenir).
/// </summary>
internal sealed record DeploymentEntry(ApiProxy Proxy, long ProxyVersion, bool Refreshed);

/// <summary>
/// Revizyonlu dağıtım (docs/yonetim-api.md "Dağıtım ve revizyonlar"; FR-12, K-021). Her işlem ortamın tam snapshot'ından
/// yeni bir revizyon üretir ve snapshot'ı Worker'ın hattıyla (<see cref="SnapshotCheck"/>) doğrular. Denetim, yazma ve
/// audit tek yazma işlemindedir (tek yazıcı); hata durumunda hiçbir şey yazılmaz. <c>dry_run</c> aynı denetimleri bir
/// okuma işleminde çalıştırır. Revizyon üreten her commit'ten sonra ortamın <see cref="RevisionFeed"/> sinyali verilir.
/// Core hattından sonra kontrol düzleminin üç kuralı uygulanır: <c>certificate_not_valid_now</c>, <c>secret_required</c>
/// (FR-17.4, K-031) ve <c>proxy_key_required</c> (K-034 (j)). Proxy key (K-034 (e)): deploy'un hedefi ile redeploy ve
/// rollback'teki her proxy <c>proxy_key</c>'i ortamın güncel <see cref="ProxyKeyDocument"/>'ından alır (belge yoksa alan
/// yazılmaz); undeploy'da ve deploy'daki öteki proxy'lerde etkin revizyondaki değer korunur. Saklama (FR-12.3): her
/// yazan dağıtım, aynı işlemde ortamın revizyonlarını <see cref="ControlPlaneOptions.RevisionRetainCount"/>'a göre en çok
/// <see cref="PruneBatchLimit"/> satır budar ve sildiyse <see cref="PruneAction"/> audit satırını yazar. Rota çakışması
/// (K-040 (i)) dağıtımı engellemez: her eylem ve <c>dry_run</c> yanıtta uyarı döner; sonuç depoya ve audit'e yazılmaz.
/// </summary>
internal sealed partial class DeploymentService(
    IConfigStore store,
    EnvironmentRevisions revisions,
    SnapshotComposer composer,
    RevisionCodec codec,
    ControlPlanePolicyRegistry policies,
    RevisionFeed feed,
    VariableStore variables,
    ControlPlaneOptions options,
    TimeProvider time,
    ILogger<DeploymentService> logger)
{
    internal const string AuditPrefix = "deployment.";
    internal const string PruneAction = "revision.prune";

    /// <summary>
    /// Bir dağıtımın en çok budadığı revizyon sayısı: tek yazıcılı depoda yazma işlemi kısa kalır; kalan adaylar sonraki
    /// dağıtımlarda silinir.
    /// </summary>
    internal const int PruneBatchLimit = 1000;

    internal const int MaxErrors = 100;

    /// <summary>Bir yanıttaki en çok rota çakışması; toplam kesilmez.</summary>
    internal const int MaxRouteConflicts = 100;

    internal const string TooLargeMessage = "The snapshot exceeds 16 MiB.";
    internal const string UnknownProxyMessage = "The proxy draft no longer exists.";
    internal const string ActiveTargetMessage = "target_revision must not be the active revision.";
    internal const string NotValidNowMessage = "The keystore certificate is not valid at the deployment time.";
    internal const string SecretRequiredMessage = "The referenced variable must be a secret variable.";
    internal const string ProxyKeyRequiredMessage =
        "The proxy uses a proxy-key policy but has no proxy key in the target environment.";
    internal const string RouteConflictMessage =
        "The endpoint has the same path, host, header and method criteria as an endpoint of an earlier proxy; " +
        "requests go to the earlier proxy.";

    private const string ProxiesPrefix = "$.proxies[";
    private const string GlobalPoliciesPrefix = "$.policies[";
    private const string PoliciesSegment = ".policies[";
    private const string EndpointsSegment = ".endpoints[";
    private const string KeystoresPath = "$.environment.tls.keystores";

    /// <summary>
    /// İsteği uygular ve sonucu döndürür. İstek alan kurallarından geçmiş olmalıdır. Hatalar
    /// <see cref="ManagementProblemException"/>'dır: 404 ERR-603, 409 ERR-802/803/807, 422 ERR-602/801.
    /// </summary>
    public async Task<DeploymentResult> ExecuteAsync(HttpContext context, string environment, DeploymentRequest request,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentException.ThrowIfNullOrEmpty(environment);
        ArgumentNullException.ThrowIfNull(request);

        if (request.DryRun)
        {
            await using var read = await store.BeginAsync(StoreAccess.Read, ct);
            var checkedPlan = await PlanAsync(read, environment, request, ct);
            return Result(environment, request.Action, null, checkedPlan);
        }

        await using var transaction = await store.BeginAsync(StoreAccess.Write, ct);
        var plan = await PlanAsync(transaction, environment, request, ct);
        var revision = await transaction.TryAdvanceRevisionAsync(environment, plan.Counter, ct)
            ?? throw new ManagementProblemException(ManagementErrors.RevisionConflict);
        if (revision != plan.Counter + 1)
        {
            throw new InvalidOperationException("The revision counter advanced to an unexpected value.");
        }

        var actor = Actor(context);
        var proxyId = request.Action is DeploymentActions.Deploy or DeploymentActions.Undeploy ? request.ProxyId : null;
        var manifest = RevisionManifestEntry.Write(
            [.. plan.Entries.Select(e => new RevisionManifestEntry { Id = e.Proxy.Id, ProxyVersion = e.ProxyVersion })]);
        var record = new RevisionWrite(environment, revision, actor, request.Action, proxyId, plan.SourceRevision,
            request.Description, request.Keep, manifest, codec.Encode(environment, revision, plan.Serialized));
        if (!await transaction.TryInsertRevisionAsync(record, ct))
        {
            throw new InvalidOperationException("A revision record already exists for the new revision.");
        }

        await SyncDocumentsAsync(transaction, environment, revision, plan.Entries, actor, ct);
        var target = DocumentKinds.Environment + "/" + environment;
        await AuditLog.AppendAsync(transaction, context, AuditPrefix + request.Action, target,
            Details(revision, proxyId, plan.SourceRevision), ct);

        // Yeni revizyon etkin olduğu için korunur; keep'li revizyonlar ve en yeni RetainCount revizyon aday değildir.
        var pruned = await transaction.PruneRevisionsAsync(environment, options.RevisionRetainCount, revision,
            PruneBatchLimit, ct);
        if (pruned.Count > 0)
        {
            await AuditLog.AppendAsync(transaction, context, PruneAction, target,
                new Dictionary<string, object?> { ["count"] = pruned.Count, ["through"] = pruned.MaxDeleted }, ct);
        }

        await transaction.CommitAsync(ct);

        // Bekleyen olay akışları ve yoklamalar commit'ten sonra uyanır; sinyal kaybolsa da akış depoyu bir kalp
        // atışı içinde yeniden okur.
        feed.Signal(environment);
        foreach (var keystore in plan.Expiring)
        {
            LogDeployedCertificateExpiring(logger, environment, revision, keystore.Name, keystore.RemainingDays);
        }

        return Result(environment, request.Action, revision, plan);
    }

    /// <summary>Ortam yoksa 404 ERR-603.</summary>
    internal static async Task EnsureEnvironmentAsync(IConfigTransaction tx, string environment, CancellationToken ct)
    {
        if (await tx.GetDocumentAsync(DocumentKinds.Environment, "", environment, ct) is null)
        {
            throw new ManagementProblemException(ManagementErrors.NotFound);
        }
    }

    /// <summary>
    /// Rollback hedefi: verilmezse etkin − 1. <paramref name="first"/>'ten küçük ya da etkin revizyondan büyük hedef
    /// 404 ERR-603, etkin revizyonun kendisi 422 <c>invalid_value</c> <c>$.target_revision</c>'dır.
    /// </summary>
    internal static long RollbackTarget(long? requested, long active, long first)
    {
        var target = requested ?? active - 1;
        if (target < first || target > active)
        {
            throw new ManagementProblemException(ManagementErrors.NotFound);
        }

        return target != active
            ? target
            : throw new ManagementProblemException(ManagementErrors.ValidationFailed,
                [new ProblemError { Path = "$.target_revision", Code = ConfigErrorCodes.InvalidValue, Message = ActiveTargetMessage }]);
    }

    /// <summary>Proxy dağıtılmışsa aynı konumda değiştirilir, değilse sona eklenir (FR-1.3 "ilk dağıtılan kazanır").</summary>
    internal static List<DeploymentEntry> Place(IReadOnlyList<DeploymentEntry> current, DeploymentEntry entry)
    {
        var entries = new List<DeploymentEntry>(current.Count + 1);
        entries.AddRange(current);
        var index = IndexOf(current, entry.Proxy.Id);
        if (index < 0)
        {
            entries.Add(entry);
        }
        else
        {
            entries[index] = entry;
        }

        return entries;
    }

    /// <summary>
    /// Yeni revizyondaki proxy'nin dağıtım belgesi. Yenilenen proxy'nin ya da önceki belgesi olmayan proxy'nin
    /// <c>deployed_at</c>/<c>deployed_by</c> değeri şimdi ve aktördür; diğerleri öncekini korur.
    /// </summary>
    internal static DeploymentDocument CreateDocument(DeploymentEntry entry, long revision, DeploymentDocument? previous,
        DateTimeOffset now, string actor)
    {
        var keep = !entry.Refreshed && previous is not null;
        return new DeploymentDocument
        {
            Revision = revision,
            ProxyVersion = entry.ProxyVersion,
            Type = TypeName(entry.Proxy),
            Name = entry.Proxy.Name,
            BasePath = entry.Proxy.BasePath,
            DeployedAt = keep ? previous!.DeployedAt : now,
            DeployedBy = keep ? previous!.DeployedBy : actor,
        };
    }

    /// <summary>
    /// Doğrulama hatalarını problem öğelerine çevirir: en çok <see cref="MaxErrors"/> öğe; yol <c>$.proxies[i]</c> ile
    /// başlıyorsa öğe o proxy'nin kimliğini, bir politika tanımının yoluyla başlıyorsa o tanımın kimliğini taşır
    /// (<see cref="PolicyId"/>). <paramref name="globalPolicies"/> snapshot'ın süzülmüş kök listesidir ve zorunludur
    /// (T-M8-04): her çağıran onu geçirir, böylece <c>$.policies[k]</c> yollarının kimliği sessizce düşmez.
    /// </summary>
    /// <exception cref="ArgumentNullException">Bir argüman null.</exception>
    internal static List<ProblemError> ToProblemErrors(IReadOnlyList<ConfigError> errors, IReadOnlyList<ApiProxy> proxies,
        IReadOnlyList<PolicyDefinition> globalPolicies)
    {
        ArgumentNullException.ThrowIfNull(errors);
        ArgumentNullException.ThrowIfNull(proxies);
        ArgumentNullException.ThrowIfNull(globalPolicies);
        var count = Math.Min(errors.Count, MaxErrors);
        var result = new List<ProblemError>(count);
        for (var i = 0; i < count; i++)
        {
            var error = errors[i];
            result.Add(new ProblemError
            {
                Path = error.Path,
                Code = error.Code,
                Message = error.Message,
                ProxyId = ProxyIndex(error.Path) is { } index && index < proxies.Count ? proxies[index].Id : null,
                PolicyId = PolicyId(error.Path, proxies, globalPolicies),
            });
        }

        return result;
    }

    /// <summary>Yol bütün bir <c>$.proxies[i]</c> segmentiyle başlıyorsa i, değilse null.</summary>
    internal static int? ProxyIndex(string path) =>
        TrySegment(path, 0, ProxiesPrefix, out var index, out _) ? index : null;

    /// <summary>
    /// Yol bir politika tanımının yoluyla başlıyorsa o tanımın kimliği (4M-12): <c>$.policies[k]</c> (snapshot'ın
    /// süzülmüş kök listesi), <c>$.proxies[i].policies[j]</c> ya da <c>$.proxies[i].endpoints[e].policies[j]</c>. Her
    /// segment bütündür (ardından yol biter ya da <c>.</c> veya <c>[</c> gelir); indeks listenin dışındaysa ya da yol başka
    /// biçimdeyse (ör. <c>$.proxies[0].global_policies[0]</c>) null.
    /// </summary>
    internal static string? PolicyId(string path, IReadOnlyList<ApiProxy> proxies,
        IReadOnlyList<PolicyDefinition> globalPolicies)
    {
        if (TrySegment(path, 0, GlobalPoliciesPrefix, out var k, out _))
        {
            return k < globalPolicies.Count ? globalPolicies[k].Id : null;
        }

        if (!TrySegment(path, 0, ProxiesPrefix, out var i, out var next) || i >= proxies.Count)
        {
            return null;
        }

        var proxy = proxies[i];
        if (TrySegment(path, next, PoliciesSegment, out var j, out _))
        {
            return j < proxy.Policies.Count ? proxy.Policies[j].Id : null;
        }

        if (TrySegment(path, next, EndpointsSegment, out var e, out next) && e < proxy.Endpoints.Count
            && TrySegment(path, next, PoliciesSegment, out j, out _))
        {
            var endpointPolicies = proxy.Endpoints[e].Policies;
            return j < endpointPolicies.Count ? endpointPolicies[j].Id : null;
        }

        return null;
    }

    // start'tan itibaren prefix + ondalık indeks + ']' segmenti varsa indeksi ve segmentten sonraki konumu verir;
    // segmentten sonra yol biter ya da '.' veya '[' gelir. İşaretli ya da boş indeks segment değildir.
    private static bool TrySegment(string path, int start, string prefix, out int index, out int next)
    {
        index = 0;
        next = 0;
        if (!path.AsSpan(start).StartsWith(prefix, StringComparison.Ordinal))
        {
            return false;
        }

        var digits = start + prefix.Length;
        var close = path.IndexOf(']', digits);
        if (close < 0 || (close + 1 < path.Length && path[close + 1] is not ('.' or '['))
            || !int.TryParse(path.AsSpan(digits, close - digits), NumberStyles.None, CultureInfo.InvariantCulture,
                out index))
        {
            return false;
        }

        next = close + 1;
        return true;
    }

    // İstek kurallarının 1 ve 4–6. adımları (docs/yonetim-api.md "Dağıtım ve revizyonlar").
    private async Task<Plan> PlanAsync(IConfigTransaction tx, string environment, DeploymentRequest request,
        CancellationToken ct)
    {
        await EnsureEnvironmentAsync(tx, environment, ct);

        // Enkarnasyon kaydı yoksa hiçbir revizyon görünmez (EnvironmentRevisions ile aynı kural).
        var counter = await tx.GetRevisionAsync(environment, ct);
        var first = await revisions.GetFirstRevisionAsync(tx, environment, ct) ?? counter + 1;
        var active = EnvironmentRevisions.Active(counter, first);
        if (request.ExpectedRevision is { } expected && expected != active)
        {
            throw new ManagementProblemException(ManagementErrors.RevisionConflict);
        }

        List<DeploymentEntry> entries;
        long? source = null;
        switch (request.Action)
        {
            case DeploymentActions.Deploy:
                var stored = await tx.GetDocumentAsync(DocumentKinds.Proxy, "", request.ProxyId!, ct)
                    ?? throw new ManagementProblemException(ManagementErrors.NotFound);
                if (request.ProxyVersion is { } reviewed && reviewed != stored.Version)
                {
                    throw new ManagementProblemException(ManagementErrors.ProxyVersionConflict);
                }

                // Hedef proxy ortamın güncel anahtarını alır; öteki proxy'ler etkin revizyondakini korur (K-034 (e)).
                var draft = ProxyEndpoints.ReadProxy(stored, logger);
                draft = draft with { ProxyKey = await CurrentKeyAsync(tx, environment, draft.Id, ct) };
                entries = Place(await ActiveEntriesAsync(tx, environment, active, ct),
                    new DeploymentEntry(draft, stored.Version, Refreshed: true));
                break;

            case DeploymentActions.Undeploy:
                entries = await ActiveEntriesAsync(tx, environment, active, ct);
                var index = IndexOf(entries, request.ProxyId!);
                if (index < 0)
                {
                    throw new ManagementProblemException(ManagementErrors.NotDeployed);
                }

                entries.RemoveAt(index);
                break;

            case DeploymentActions.Redeploy:
                if (active == 0)
                {
                    throw new ManagementProblemException(ManagementErrors.NotFound);
                }

                var activeEntries = await ActiveEntriesAsync(tx, environment, active, ct);
                entries = await WithCurrentKeysAsync(tx, environment, activeEntries, ct);
                break;

            case DeploymentActions.Rollback:
                var target = RollbackTarget(request.TargetRevision, active, first);
                var record = await tx.GetRevisionRecordAsync(environment, target, ct)
                    ?? throw new ManagementProblemException(ManagementErrors.NotFound);
                entries = Entries(environment, record, refreshed: true);
                await EnsureDraftsAsync(tx, entries, ct);

                // Hedefteki anahtar değil güncel anahtar girer: rollback yenilenmiş anahtarı geri getirmez (K-021 emsali).
                entries = await WithCurrentKeysAsync(tx, environment, entries, ct);
                source = target;
                break;

            default:
                throw new ArgumentException("The request action is not a deployment action.", nameof(request));
        }

        // Boyut sınırı doğrulamadan önce denetlenir: Worker'ın ve bağımsız gateway'in yükleyemeyeceği revizyon üretilmez.
        var proxies = entries.ConvertAll(e => e.Proxy);
        var snapshot = await composer.ComposeAsync(tx, environment, counter + 1, proxies, ct);
        var serialized = SnapshotSerializer.Serialize(snapshot);
        if (serialized.Length > SnapshotSerializer.MaxSnapshotBytes)
        {
            throw Invalid([new ProblemError { Path = "$", Code = ConfigErrorCodes.SnapshotTooLarge, Message = TooLargeMessage }]);
        }

        // Çözülmüş snapshot yalnız doğrulama ve çakışma hesabı içindir; saklanan içerik çözülmemiş snapshot'tır.
        if (!SnapshotCheck.TryValidate(snapshot, policies.GetValidator, out var resolved, out var errors))
        {
            throw Invalid(ToProblemErrors(errors, proxies, snapshot.Policies));
        }

        // Kontrol düzleminin kuralları Core hattından sonraki aşamadır: başvurular tanımlıdır, zincirler geçerlidir.
        var keystores = KeystoreValidity(snapshot, time.GetUtcNow());
        var ruleErrors = new List<ConfigError>(keystores.Errors);
        ruleErrors.AddRange(await SecretRequiredAsync(tx, environment, snapshot, ct));

        // K-034 (j) deploy, redeploy ve rollback'i kapsar; undeploy kuralı uygulamaz (docs/yonetim-api.md).
        if (request.Action is not DeploymentActions.Undeploy)
        {
            ruleErrors.AddRange(await ProxyKeyRequiredAsync(tx, environment, proxies, snapshot.Policies, ct));
        }

        if (ruleErrors.Count > 0)
        {
            throw Invalid(ToProblemErrors(ruleErrors, proxies, snapshot.Policies));
        }

        return new Plan(counter, entries, source, serialized, keystores.Expiring,
            RouteConflicts.Compute(resolved, MaxRouteConflicts));
    }

    /// <summary>
    /// <c>certificate_not_valid_now</c> (K-031 (g) ve notu): keystore zincirinin her sertifikası (yaprak ve ara
    /// sertifikalar) dağıtım anında geçerlilik aralığında olmalıdır (<c>NotBefore ≤ now &lt; NotAfter</c>, UTC); yol
    /// <c>…keystores.&lt;ad&gt;.certificate_chain</c>'dir. Truststore denetlenmez. Zincirin en erken bitişine en çok 30 gün
    /// kalan geçerli keystore'lar <c>Expiring</c>'de döner. Core kuralları ve Worker davranışı değişmez: Worker eski
    /// revizyonu süre yüzünden reddetmez. Sıra keystore'ların ordinal ad sırasıdır (<see cref="TlsInventory"/>).
    /// </summary>
    internal static (List<ConfigError> Errors, List<ExpiringKeystore> Expiring) KeystoreValidity(ConfigSnapshot snapshot,
        DateTimeOffset now)
    {
        var errors = new List<ConfigError>();
        var expiring = new List<ExpiringKeystore>();
        if (snapshot.Environment.Tls is not { } tls)
        {
            return (errors, expiring);
        }

        var chains = new Dictionary<string, TlsInventoryItem>(StringComparer.Ordinal);
        foreach (var item in TlsInventory.Read(tls))
        {
            if (item.Kind == TlsMaterialKind.Keystore)
            {
                chains.Add(item.Name, item);
            }
        }

        foreach (var name in tls.Keystores.Keys)
        {
            // Zincir Core doğrulamasından geçmiştir; envantere girmediyse okunamamıştır ve geçersiz sayılır (fail-closed).
            if (!chains.TryGetValue(name, out var chain) || !IsValidAt(chain, now))
            {
                errors.Add(new ConfigError(KeystoresPath + "." + name + ".certificate_chain",
                    ConfigErrorCodes.CertificateNotValidNow, NotValidNowMessage));
            }
            else if (CertificateExpiry.Stage(chain.EarliestNotAfter, now) != CertificateExpiryStage.None)
            {
                expiring.Add(new ExpiringKeystore(name, CertificateExpiry.RemainingDays(chain.EarliestNotAfter, now)));
            }
        }

        return (errors, expiring);
    }

    /// <summary>
    /// <c>secret_required</c> (K-031 (b), (c)): <see cref="SecretReferences.Collect"/>'in her başvurusunun (keystore
    /// <c>private_key</c>'leri, politika <c>client_secret</c>'ları, <c>sticky_session.signing_key</c>'ler) andığı değişken
    /// ortamın etkin kapsamında (ortama özel değişken, yoksa global) secret olmalıdır. Tanımsız değişkeni Core'un
    /// <c>undefined_variable</c> aşaması raporlamıştır. Değer okunmaz ve zarf çözülmez; hata yalnız yolu ve sabit mesajı
    /// taşır.
    /// </summary>
    private async Task<List<ConfigError>> SecretRequiredAsync(IConfigTransaction tx, string environment,
        ConfigSnapshot snapshot, CancellationToken ct)
    {
        var errors = new List<ConfigError>();
        var references = SecretReferences.Collect(snapshot);
        if (references.Count == 0)
        {
            return errors;
        }

        var effective = await variables.ReadEffectiveAsync(tx, environment,
            references.Select(reference => reference.VariableName), ct);
        foreach (var reference in references)
        {
            if (effective.TryGetValue(reference.VariableName, out var variable) && !variable.Secret)
            {
                errors.Add(new ConfigError(reference.Path, ConfigErrorCodes.SecretRequired, SecretRequiredMessage));
            }
        }

        return errors;
    }

    /// <summary>
    /// <c>proxy_key_required</c> (K-034 (j)): yeni snapshot'ta anahtarı olmayan <c>proxy-key</c> politikalı proxy'nin hedef
    /// ortamda da anahtarı yoksa yol <c>$.proxies[i]</c>'dir. Sıra proxy sırasıdır. Deploy'un hedefi, redeploy ve rollback
    /// anahtarı ortamdan okur; deploy'daki öteki proxy'ler etkin revizyondakini korur (K-034 (e)) ve anılan global politika
    /// sonradan <c>proxy-key</c> olmuşsa onlar da burada yakalanır. Ortamda anahtarı olan böyle bir proxy geçer: anahtar
    /// revizyona yalnız kendi dağıtımıyla girer ve "ortamda anahtar yok" iletisi doğru olmaz.
    /// </summary>
    private static async Task<List<ConfigError>> ProxyKeyRequiredAsync(IConfigTransaction tx, string environment,
        IReadOnlyList<ApiProxy> proxies, IReadOnlyList<PolicyDefinition> globalPolicies, CancellationToken ct)
    {
        var errors = new List<ConfigError>();
        for (var i = 0; i < proxies.Count; i++)
        {
            var proxy = proxies[i];
            if (proxy.ProxyKey is null && UsesProxyKey(proxy, globalPolicies)
                && await tx.GetDocumentAsync(DocumentKinds.ProxyKey, environment, proxy.Id, ct) is null)
            {
                errors.Add(new ConfigError(string.Create(CultureInfo.InvariantCulture, $"{ProxiesPrefix}{i}]"),
                    ConfigErrorCodes.ProxyKeyRequired, ProxyKeyRequiredMessage));
            }
        }

        return errors;
    }

    /// <summary>
    /// Proxy'nin kendi politikalarından, endpoint politikalarından ya da proxy veya endpoint düzeyinde andığı global
    /// politikalardan biri <c>proxy-key</c> türündeyse true. Anılan politikalar <paramref name="globalPolicies"/>'te
    /// (snapshot'ın süzülmüş listesi) aranır.
    /// </summary>
    internal static bool UsesProxyKey(ApiProxy proxy, IReadOnlyList<PolicyDefinition> globalPolicies)
    {
        if (HasProxyKeyPolicy(proxy.Policies) || ReferencesProxyKeyPolicy(proxy.GlobalPolicies, globalPolicies))
        {
            return true;
        }

        foreach (var endpoint in proxy.Endpoints)
        {
            if (HasProxyKeyPolicy(endpoint.Policies) || ReferencesProxyKeyPolicy(endpoint.GlobalPolicies, globalPolicies))
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasProxyKeyPolicy(IReadOnlyList<PolicyDefinition> policies) =>
        policies.Any(policy => string.Equals(policy.Type, ProxyKeySettings.PolicyType, StringComparison.Ordinal));

    private static bool ReferencesProxyKeyPolicy(IReadOnlyList<string> ids, IReadOnlyList<PolicyDefinition> globalPolicies) =>
        ids.Any(id => globalPolicies.Any(policy => string.Equals(policy.Id, id, StringComparison.Ordinal)
            && string.Equals(policy.Type, ProxyKeySettings.PolicyType, StringComparison.Ordinal)));

    // Bitiş zincirin en erken bitişidir; başlangıç her sertifikada denetlenir. DER'ler envanterde doğrulanmıştır.
    private static bool IsValidAt(TlsInventoryItem chain, DateTimeOffset now)
    {
        if (now >= chain.EarliestNotAfter)
        {
            return false;
        }

        foreach (var der in chain.Certificates)
        {
            using var certificate = X509CertificateLoader.LoadCertificate(der.Span);
            if (now < new DateTimeOffset(certificate.NotBefore.ToUniversalTime(), TimeSpan.Zero))
            {
                return false;
            }
        }

        return true;
    }

    // Etkin revizyonun proxy'leri (dağıtım tabanı); revizyon yoksa boş.
    private async Task<List<DeploymentEntry>> ActiveEntriesAsync(IConfigTransaction tx, string environment, long active,
        CancellationToken ct)
    {
        if (active == 0)
        {
            return [];
        }

        var record = await tx.GetRevisionRecordAsync(environment, active, ct)
            ?? throw new InvalidOperationException("The active revision record does not exist.");
        return Entries(environment, record, refreshed: false);
    }

    // Revizyonun içeriği ve manifesti; ikisi aynı proxy'leri aynı sırayla taşımalıdır (fail-closed).
    private List<DeploymentEntry> Entries(string environment, RevisionRecord record, bool refreshed)
    {
        var snapshot = codec.Decode(environment, record.Revision, record.Content);
        var manifest = RevisionManifestEntry.Read(record.Manifest);
        if (manifest.Count != snapshot.Proxies.Count)
        {
            throw new InvalidDataException("The revision manifest does not match the revision content.");
        }

        var entries = new List<DeploymentEntry>(manifest.Count);
        for (var i = 0; i < manifest.Count; i++)
        {
            var proxy = snapshot.Proxies[i];
            if (!string.Equals(manifest[i].Id, proxy.Id, StringComparison.Ordinal))
            {
                throw new InvalidDataException("The revision manifest does not match the revision content.");
            }

            entries.Add(new DeploymentEntry(proxy, manifest[i].ProxyVersion, refreshed));
        }

        return entries;
    }

    // Proxy'nin bu ortamdaki güncel anahtarı (K-034 (b), (e)); belge yoksa null ve alan snapshot'a yazılmaz.
    private async Task<ProxyKeySettings?> CurrentKeyAsync(IConfigTransaction tx, string environment, string proxyId,
        CancellationToken ct) =>
        await tx.GetDocumentAsync(DocumentKinds.ProxyKey, environment, proxyId, ct) is { } stored
            ? ProxyKeyDocument.Read(stored, logger).ToSettings()
            : null;

    // Redeploy ve rollback: her proxy'nin anahtarı ortamın güncel belgesinden gelir; sıra ve sürümler değişmez.
    private async Task<List<DeploymentEntry>> WithCurrentKeysAsync(IConfigTransaction tx, string environment,
        List<DeploymentEntry> entries, CancellationToken ct)
    {
        for (var i = 0; i < entries.Count; i++)
        {
            var proxy = entries[i].Proxy;
            var key = await CurrentKeyAsync(tx, environment, proxy.Id, ct);
            entries[i] = entries[i] with { Proxy = proxy with { ProxyKey = key } };
        }

        return entries;
    }

    // "Dağıtılmış proxy'nin taslağı vardır" değişmezi: taslağı silinmiş proxy'ye rollback yapılmaz.
    private static async Task EnsureDraftsAsync(IConfigTransaction tx, List<DeploymentEntry> entries, CancellationToken ct)
    {
        var errors = new List<ProblemError>();
        for (var i = 0; i < entries.Count && errors.Count < MaxErrors; i++)
        {
            var id = entries[i].Proxy.Id;
            if (await tx.GetDocumentAsync(DocumentKinds.Proxy, "", id, ct) is null)
            {
                errors.Add(new ProblemError
                {
                    Path = string.Create(CultureInfo.InvariantCulture, $"{ProxiesPrefix}{i}]"),
                    Code = ManagementErrorCodes.UnknownProxy,
                    Message = UnknownProxyMessage,
                    ProxyId = id,
                });
            }
        }

        if (errors.Count > 0)
        {
            throw Invalid(errors);
        }
    }

    // Dağıtım belgelerini yeni revizyonla eşitler: snapshot'taki her proxy yazılır, olmayanlarınki silinir.
    private async Task SyncDocumentsAsync(IConfigTransaction tx, string environment, long revision,
        IReadOnlyList<DeploymentEntry> entries, string actor, CancellationToken ct)
    {
        var existing = new Dictionary<string, StoredDocument>(StringComparer.Ordinal);
        foreach (var stored in await tx.ListDocumentsAsync(DocumentKinds.Deployment, environment, ct))
        {
            existing.Add(stored.Id, stored);
        }

        var now = time.GetUtcNow();
        foreach (var entry in entries)
        {
            var id = entry.Proxy.Id;
            existing.Remove(id, out var stored);
            var previous = stored is null || entry.Refreshed ? null : DeploymentDocument.Read(stored, logger);
            var write = new DocumentWrite(DocumentKinds.Deployment, environment, id, DocumentKinds.CurrentVersion,
                CreateDocument(entry, revision, previous, now, actor).ToJson());
            var written = stored is null
                ? await tx.TryInsertDocumentAsync(write, ct)
                : await tx.TryUpdateDocumentAsync(write, stored.Version, ct) is not null;
            if (!written)
            {
                throw new InvalidOperationException("The deployment document could not be written.");
            }
        }

        foreach (var stored in existing.Values)
        {
            if (!await tx.TryDeleteDocumentAsync(DocumentKinds.Deployment, environment, stored.Id, stored.Version, ct))
            {
                throw new InvalidOperationException("The deployment document could not be deleted.");
            }
        }
    }

    private static int IndexOf(IReadOnlyList<DeploymentEntry> entries, string id)
    {
        for (var i = 0; i < entries.Count; i++)
        {
            if (string.Equals(entries[i].Proxy.Id, id, StringComparison.Ordinal))
            {
                return i;
            }
        }

        return -1;
    }

    // Tür snapshot'taki dize değeridir (ör. rest); kanonik JSON'dan okunur.
    private static string TypeName(ApiProxy proxy)
    {
        using var json = JsonDocument.Parse(SnapshotSerializer.SerializeProxy(proxy));
        return json.RootElement.GetProperty("type").GetString() ?? "";
    }

    // Revizyon kaydının ve dağıtım belgesinin aktörü audit satırınınkiyle aynı kuraldandır.
    private static string Actor(HttpContext context) =>
        context.User.FindFirst(AuditLog.ActorClaimType)?.Value ?? AuditLog.AnonymousActor;

    private static Dictionary<string, object?> Details(long revision, string? proxyId, long? sourceRevision)
    {
        var details = new Dictionary<string, object?> { ["revision"] = revision };
        if (proxyId is not null)
        {
            details["proxy_id"] = proxyId;
        }

        if (sourceRevision is { } source)
        {
            details["source_revision"] = source;
        }

        return details;
    }

    private static DeploymentResult Result(string environment, string action, long? revision, Plan plan) => new()
    {
        Environment = environment,
        Action = action,
        Revision = revision,
        DryRun = revision is null,
        Proxies = [.. plan.Entries.Select(e => e.Proxy.Id)],

        // Uyarı yoksa iki alan da yazılmaz: boş liste ve 0 sözleşmede yoktur.
        Warnings = plan.Conflicts.Total == 0 ? null : [.. plan.Conflicts.Items.Select(RouteConflictWarning)],
        WarningCount = plan.Conflicts.Total == 0 ? null : plan.Conflicts.Total,
    };

    private static DeploymentWarning RouteConflictWarning(RouteConflictItem item) => new()
    {
        Code = DeploymentWarningCodes.RouteConflict,
        Path = item.Path,
        Message = RouteConflictMessage,
        ProxyId = item.ProxyId,
        WinnerProxyId = item.WinnerProxyId,
        WinnerPath = item.WinnerPath,
    };

    private static ManagementProblemException Invalid(IReadOnlyList<ProblemError> errors) =>
        new(ManagementErrors.DeploymentInvalid, errors);

    [LoggerMessage(EventId = 1, EventName = "DeployedCertificateExpiring", Level = LogLevel.Warning,
        Message = "Revision {Revision} of environment {Environment} was deployed with keystore {Keystore} whose "
            + "certificate expires in {RemainingDays} day(s).")]
    private static partial void LogDeployedCertificateExpiring(ILogger logger, string environment, long revision,
        string keystore, int remainingDays);

    private sealed record Plan(long Counter, List<DeploymentEntry> Entries, long? SourceRevision, byte[] Serialized,
        List<ExpiringKeystore> Expiring, RouteConflictResult Conflicts);
}

/// <summary>
/// Zincirinin en erken bitişine en çok 30 gün kalan geçerli keystore: keystore adı ve kalan tam gün.
/// </summary>
internal sealed record ExpiringKeystore(string Name, int RemainingDays);
