using AiConvertor.Agent;

namespace AiConvertor.Host;

/// <summary>
/// Agent olaylarının log karşılığı; kategori <c>AiConvertor.Agent</c>, olay adı Agent'taki yöntemin adıdır. Agent
/// kullanılamayan durumu ve reddedilen ya da çekilemeyen kimlik kümesini Warning, reddedilen yerel snapshot'ı ve hatayla
/// duran oturum döngüsünü Error, olağan akışı Information düzeyinde yazar. Olay argümanları secret, anahtar, sertifika
/// gövdesi ya da token içermez; mesajlar yalnız argümanları (ortam, revizyon ya da nesil, kod ya da neden) yazar.
/// Yenileme taşıma hatası alt nedeniyle (K-035) yazılır; istisnanın iletisi yazılmaz.
/// </summary>
internal sealed partial class LoggingAgentEvents(ILoggerFactory loggerFactory) : AgentEvents
{
    internal const string Category = "AiConvertor.Agent";

    // Taşıma hatasının alt nedenli biçimi (K-035): adı yine CertificateRenewalFailed'dır (ada bağlı alarm iki biçimi de
    // görür), EventId'si kendinedir (21; her olay yönteminin ayrı EventId'si vardır). Kaynak üretici aynı adı iki yönteme
    // vermez (SYSLIB1025); şablon elle tanımlanır. İstisna geçirilmez: iletisi (yerelleşir, adres taşıyabilir) loga girmez.
    private static readonly Action<ILogger, string, string, Exception?> LogCertificateRenewalTransportFailed =
        LoggerMessage.Define<string, string>(LogLevel.Warning, new EventId(21, nameof(CertificateRenewalFailed)),
            "Worker certificate renewal failed: {Code} ({Reason}); it will be retried.");

    private readonly ILogger _logger = loggerFactory.CreateLogger(Category);

    public override void LocalSnapshotActivated(string environment, long revision) =>
        LogLocalSnapshotActivated(_logger, environment, revision);

    public override void LocalSnapshotRejected(long revision, string code) =>
        LogLocalSnapshotRejected(_logger, revision, code);

    public override void LocalStateUnreadable(string reason) => LogLocalStateUnreadable(_logger, reason);

    public override void Enrolled(string workerId, string environment) => LogEnrolled(_logger, workerId, environment);

    public override void EnrollmentRequired() => LogEnrollmentRequired(_logger);

    public override void EnrollmentFailed(string code) => LogEnrollmentFailed(_logger, code);

    public override void CertificateRenewed(DateTimeOffset notAfter) => LogCertificateRenewed(_logger, notAfter);

    public override void CertificateRenewalFailed(string code) => LogCertificateRenewalFailed(_logger, code);

    public override void CertificateRenewalFailed(string code, string reason) =>
        LogCertificateRenewalTransportFailed(_logger, code, reason, null);

    public override void WorkerRevoked() => LogWorkerRevoked(_logger);

    public override void SyncConnected(string transport) => LogSyncConnected(_logger, transport);

    public override void SyncDisconnected(string reason) => LogSyncDisconnected(_logger, reason);

    public override void RevisionApplied(long revision) => LogRevisionApplied(_logger, revision);

    public override void LocalStateWriteFailed(string reason) => LogLocalStateWriteFailed(_logger, reason);

    public override void RevisionRejected(long revision, string code) => LogRevisionRejected(_logger, revision, code);

    public override void SessionLoopFaulted(string loop, string exceptionType) =>
        LogSessionLoopFaulted(_logger, loop, exceptionType);

    public override void IdentitySetApplied(string environment, long generation) =>
        LogIdentitySetApplied(_logger, environment, generation);

    public override void IdentitySetRejected(long generation, string code) =>
        LogIdentitySetRejected(_logger, generation, code);

    public override void IdentitySetFetchFailed(long generation, string reason) =>
        LogIdentitySetFetchFailed(_logger, generation, reason);

    public override void LocalIdentitySetActivated(string environment, long generation) =>
        LogLocalIdentitySetActivated(_logger, environment, generation);

    public override void LocalIdentitySetRejected(long generation, string code) =>
        LogLocalIdentitySetRejected(_logger, generation, code);

    [LoggerMessage(EventId = 1, EventName = nameof(LocalSnapshotActivated), Level = LogLevel.Information,
        Message = "Local snapshot revision {Revision} of environment {Environment} was activated.")]
    private static partial void LogLocalSnapshotActivated(ILogger logger, string environment, long revision);

    [LoggerMessage(EventId = 2, EventName = nameof(LocalSnapshotRejected), Level = LogLevel.Error,
        Message = "Local snapshot revision {Revision} was rejected with {Code}; it was not activated.")]
    private static partial void LogLocalSnapshotRejected(ILogger logger, long revision, string code);

    [LoggerMessage(EventId = 3, EventName = nameof(LocalStateUnreadable), Level = LogLevel.Warning,
        Message = "Agent local state could not be used: {Reason}.")]
    private static partial void LogLocalStateUnreadable(ILogger logger, string reason);

    [LoggerMessage(EventId = 4, EventName = nameof(Enrolled), Level = LogLevel.Information,
        Message = "Worker {WorkerId} enrolled in environment {Environment}.")]
    private static partial void LogEnrolled(ILogger logger, string workerId, string environment);

    [LoggerMessage(EventId = 5, EventName = nameof(EnrollmentRequired), Level = LogLevel.Warning,
        Message = "The worker has no valid identity and cannot enroll; provide a new enrollment token "
            + "(Agent:EnrollmentToken). Traffic continues with the local revision, if any.")]
    private static partial void LogEnrollmentRequired(ILogger logger);

    [LoggerMessage(EventId = 6, EventName = nameof(EnrollmentFailed), Level = LogLevel.Warning,
        Message = "Enrollment attempt failed: {Code}.")]
    private static partial void LogEnrollmentFailed(ILogger logger, string code);

    [LoggerMessage(EventId = 7, EventName = nameof(CertificateRenewed), Level = LogLevel.Information,
        Message = "Worker certificate renewed; valid until {NotAfter:O}.")]
    private static partial void LogCertificateRenewed(ILogger logger, DateTimeOffset notAfter);

    [LoggerMessage(EventId = 8, EventName = nameof(CertificateRenewalFailed), Level = LogLevel.Warning,
        Message = "Worker certificate renewal failed: {Code}; it will be retried.")]
    private static partial void LogCertificateRenewalFailed(ILogger logger, string code);

    [LoggerMessage(EventId = 9, EventName = nameof(WorkerRevoked), Level = LogLevel.Warning,
        Message = "The control plane does not recognize this worker (revoked); sync and renewal stopped, traffic "
            + "continues with the active revision.")]
    private static partial void LogWorkerRevoked(ILogger logger);

    [LoggerMessage(EventId = 10, EventName = nameof(SyncConnected), Level = LogLevel.Information,
        Message = "Sync channel connected ({Transport}).")]
    private static partial void LogSyncConnected(ILogger logger, string transport);

    [LoggerMessage(EventId = 11, EventName = nameof(SyncDisconnected), Level = LogLevel.Warning,
        Message = "Sync channel disconnected ({Reason}); retrying, traffic continues with the active revision.")]
    private static partial void LogSyncDisconnected(ILogger logger, string reason);

    [LoggerMessage(EventId = 12, EventName = nameof(RevisionApplied), Level = LogLevel.Information,
        Message = "Revision {Revision} applied.")]
    private static partial void LogRevisionApplied(ILogger logger, long revision);

    [LoggerMessage(EventId = 13, EventName = nameof(LocalStateWriteFailed), Level = LogLevel.Warning,
        Message = "Agent local state could not be written: {Reason}; check the agent data directory.")]
    private static partial void LogLocalStateWriteFailed(ILogger logger, string reason);

    [LoggerMessage(EventId = 14, EventName = nameof(RevisionRejected), Level = LogLevel.Warning,
        Message = "Revision {Revision} was rejected with {Code}; the previous revision stays active.")]
    private static partial void LogRevisionRejected(ILogger logger, long revision, string code);

    // İstisna nesnesi parametre değildir: mesajı ve yığını (yol ya da sunucudan gelen metin) loga girmez.
    [LoggerMessage(EventId = 15, EventName = nameof(SessionLoopFaulted), Level = LogLevel.Error,
        Message = "Agent session loop {Loop} faulted with {ExceptionType}; the loop restarts after a backoff delay.")]
    private static partial void LogSessionLoopFaulted(ILogger logger, string loop, string exceptionType);

    [LoggerMessage(EventId = 16, EventName = nameof(IdentitySetApplied), Level = LogLevel.Information,
        Message = "Identity set generation {Generation} of environment {Environment} applied.")]
    private static partial void LogIdentitySetApplied(ILogger logger, string environment, long generation);

    // Reddedilen küme yerine önceki küme etkin kalır; yeni ya da silinmiş kimlik bilgileri bu Worker'a yansımaz.
    [LoggerMessage(EventId = 17, EventName = nameof(IdentitySetRejected), Level = LogLevel.Warning,
        Message = "Identity set generation {Generation} was rejected with {Code}; the previous identity set stays "
            + "active.")]
    private static partial void LogIdentitySetRejected(ILogger logger, long generation, string code);

    [LoggerMessage(EventId = 18, EventName = nameof(IdentitySetFetchFailed), Level = LogLevel.Warning,
        Message = "Identity set generation {Generation} could not be fetched ({Reason}); the previous identity set stays "
            + "active and the fetch is retried after a backoff delay.")]
    private static partial void LogIdentitySetFetchFailed(ILogger logger, long generation, string reason);

    [LoggerMessage(EventId = 19, EventName = nameof(LocalIdentitySetActivated), Level = LogLevel.Information,
        Message = "Local identity set generation {Generation} of environment {Environment} was activated.")]
    private static partial void LogLocalIdentitySetActivated(ILogger logger, string environment, long generation);

    [LoggerMessage(EventId = 20, EventName = nameof(LocalIdentitySetRejected), Level = LogLevel.Warning,
        Message = "Local identity set generation {Generation} was rejected with {Code}; it was not activated.")]
    private static partial void LogLocalIdentitySetRejected(ILogger logger, long generation, string code);
}
