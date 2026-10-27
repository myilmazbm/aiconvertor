using System.Globalization;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AiConvertor.Agent.Channel;
using AiConvertor.Agent.State;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Outbound;
using AiConvertor.Core.Security;
using AiConvertor.Core.Sync;

namespace AiConvertor.Agent.Identity;

/// <summary>
/// Worker kaydı (MR-14, K-023; docs/senkron-protokolu.md "Ajan: kayıt ve yenileme"). CA sertifikası token'daki pin'le
/// doğrulanarak çekilir (<see cref="OutboundGuard.FetchPinnedRootAsync"/>); <c>enroll</c> isteği, dolayısıyla token
/// secret'ı, yalnız bu CA'ya sabitlenmiş kanaldan gönderilir. Yanıt doğrulanır, kimlik şifreli saklanır ve eski
/// <c>snapshot.bin</c> silinir. Veri dizininin yazılabilirliği kayıttan önce denetlenir.
/// </summary>
internal sealed class EnrollmentClient
{
    internal const string CsrSubject = "CN=aiconvertor-worker";
    internal const string StateWriteFailed = "state_write_failed";

    internal static readonly TimeSpan InitialRetryDelay = TimeSpan.FromSeconds(30);
    internal static readonly TimeSpan MaxRetryDelay = TimeSpan.FromMinutes(5);

    private readonly AgentOptions _options;
    private readonly OutboundGuard _guard;
    private readonly AgentStateStore _store;
    private readonly AgentEvents _events;
    private readonly TimeProvider _timeProvider;
    private readonly OutboundHandlerOptions _channelOptions;

    /// <param name="channelOptions">
    /// Bileşen kanalının bağlantı seçenekleri (K-029): CA çekimi ve kayıt kanalı aynı seçenekleri kullanır; CA çekimi
    /// kayıt yolunun ilk TLS el sıkışmasıdır.
    /// </param>
    internal EnrollmentClient(AgentOptions options, OutboundGuard guard, AgentStateStore store, AgentEvents events,
        TimeProvider timeProvider, OutboundHandlerOptions channelOptions)
    {
        _options = options;
        _guard = guard;
        _store = store;
        _events = events;
        _timeProvider = timeProvider;
        _channelOptions = channelOptions;
    }

    /// <summary>
    /// Kayıt döngüsü: geçici hatada 30 sn'den başlayıp 5 dk'da tavan yapan geri çekilmeyle yeniden dener;
    /// <see cref="AgentEvents.EnrollmentFailed"/> yalnız kod değişince üretilir. Başarıda saklanmış kimliği, kalıcı
    /// hatada (olay üretildikten sonra) null döndürür. Veri dizini yazılamıyorsa CP'ye hiçbir istek gitmeden
    /// <see cref="StateWriteFailed"/> ile biter; token tüketilmez.
    /// </summary>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> iptal edildi.</exception>
    internal async Task<AgentIdentity?> EnrollAsync(EnrollmentToken token, string tokenText, CancellationToken cancellationToken)
    {
        try
        {
            _store.EnsureWritable();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or MasterKeyException)
        {
            // Kayıt yanıtından sonra yazım başarısız olsaydı token tüketilmiş olurdu; yol düzelince aynı token geçerlidir.
            _events.EnrollmentFailed(StateWriteFailed);
            return null;
        }

        string? lastCode = null;
        for (var failures = 1; ; failures++)
        {
            var attempt = await EnrollOnceAsync(token, tokenText, cancellationToken).ConfigureAwait(false);
            if (attempt.Identity is { } identity)
            {
                return identity;
            }

            var failure = attempt.Failure;
            if (!failure.Retry || !string.Equals(failure.Code, lastCode, StringComparison.Ordinal))
            {
                _events.EnrollmentFailed(failure.Code);
            }

            if (!failure.Retry)
            {
                return null;
            }

            lastCode = failure.Code;
            await Task.Delay(ControlPlaneChannel.Backoff(failures, InitialRetryDelay, MaxRetryDelay), _timeProvider,
                cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Tek kayıt denemesi; iptal dışında istisna fırlatmaz.</summary>
    internal async Task<EnrollmentAttempt> EnrollOnceAsync(
        EnrollmentToken token, string tokenText, CancellationToken cancellationToken)
    {
        X509Certificate2 ca;
        try
        {
            ca = await _guard.FetchPinnedRootAsync(_options.ControlPlaneUrl, token.CaSha256, _timeProvider,
                _channelOptions, cancellationToken).ConfigureAwait(false);
        }
        catch (AuthenticationException)
        {
            // Pin uyuşmadı: ağdaki bir ara düğüm ya da yanlış adres olabilir; adres düzelince geçer.
            return Failed(ControlPlaneChannel.CaMismatch, retry: true);
        }
        catch (HttpRequestException ex) when (ex.StatusCode is { } status)
        {
            // ca ucunun hata gövdesi okunmaz; 5xx geçici, diğerleri kalıcıdır.
            var code = ControlPlaneChannel.UnexpectedStatusPrefix + ((int)status).ToString(CultureInfo.InvariantCulture);
            return new EnrollmentAttempt(null, ControlPlaneChannel.StatusFailure((int)status, code));
        }
        catch (Exception ex) when (ControlPlaneChannel.IsTransport(ex, cancellationToken))
        {
            return Failed(ControlPlaneChannel.Transport, retry: true);
        }

        using (ca)
        using (var key = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        {
            // Kayıt kanalı istemci sertifikası sunmaz: sabit sertifikalı fabrika (K-030) sertifikasız kurulur.
            var tls = OutboundTlsSettings.ForPinnedRootsWithClientCertificate(
                [ca], WorkloadIdentity.ControlPlaneUri, clientCertificate: null, _timeProvider);
            using var channel = new ControlPlaneChannel(_guard, tls, _options.ControlPlaneUrl, _timeProvider,
                _channelOptions);
            var request = new EnrollRequest
            {
                Token = tokenText,
                CsrPem = CreateCsr(key),
                WorkerName = _options.WorkerName,
                MaxSchemaVersion = SnapshotSerializer.CurrentSchemaVersion,
            };

            ChannelResponse<EnrollResponse> response;
            try
            {
                response = await channel.PostAsync(SyncProtocol.EnrollPath, request, SyncJsonContext.Default.EnrollRequest,
                    SyncJsonContext.Client.EnrollResponse, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ControlPlaneChannel.IsTransport(ex, cancellationToken))
            {
                return Failed(ControlPlaneChannel.Transport, retry: true);
            }

            if (response.Value is not { } enrolled)
            {
                return new EnrollmentAttempt(null, ControlPlaneChannel.StatusFailure(response.StatusCode, response.ErrorCode!));
            }

            var identity = CreateIdentity(enrolled, token, key, _timeProvider.GetUtcNow());
            if (identity is null)
            {
                return Failed(ControlPlaneChannel.ResponseInvalid, retry: false);
            }

            try
            {
                // Sıra: önce yeni kimlik, sonra eski snapshot'ın silinmesi (MR-4).
                _store.WriteIdentity(identity);
                _store.DeleteSnapshot();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or MasterKeyException
                                           or ArgumentException)
            {
                // Token tüketilmiştir; aynı token'la yeniden denemek 401 alırdı.
                return Failed(StateWriteFailed, retry: false);
            }

            return new EnrollmentAttempt(identity, default);
        }
    }

    /// <summary>Sertifika imzalama isteği: konu <see cref="CsrSubject"/>, SHA-256, PEM.</summary>
    internal static string CreateCsr(ECDsa key) =>
        new CertificateRequest(CsrSubject, key, HashAlgorithmName.SHA256).CreateSigningRequestPem();

    /// <summary>
    /// Kayıt yanıtını doğrular ve kimliği kurar; ölçütlerden biri tutmazsa null. Ölçütler: yanıttaki CA'nın SHA-256'sı
    /// token pin'ine sabit zamanda eşit; sertifika bu CA'ya zincirlenir ve clientAuth EKU'sunu taşır (TimeProvider
    /// saati); sertifikanın Worker URI'si yanıttaki (ortam, Worker id) ile aynı; açık anahtarı üretilen anahtar. Saklanan
    /// PEM'ler doğrulanmış DER'den yeniden yazılır; bitiş anı sertifikanınkidir.
    /// </summary>
    internal static AgentIdentity? CreateIdentity(EnrollResponse response, EnrollmentToken token, ECDsa key, DateTimeOffset now)
    {
        using var ca = Pem.TryLoadSingleCertificate(response.CaCertificatePem, out var loaded) ? loaded : null;
        if (ca is null || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(ca.RawData), token.CaSha256.Span))
        {
            return null;
        }

        using var certificate = ValidateIssued(response.CertificatePem, ca, response.Environment, response.WorkerId, key, now);
        return certificate is null
            ? null
            : new AgentIdentity(response.WorkerId, response.Environment, key.ExportPkcs8PrivateKey(),
                certificate.ExportCertificatePem(), ca.ExportCertificatePem(), NotAfter(certificate), token.Id, null);
    }

    /// <summary>
    /// Kayıt ve yenilemede verilen sertifikanın ortak doğrulaması: <paramref name="ca"/>'ya zincirlenir ve clientAuth
    /// EKU'sunu açıkça taşır (<see cref="PinnedChain.Verify"/>: iptal denetimi yok, ağdan indirme yok,
    /// <paramref name="now"/> anında), tek Worker URI'si (<paramref name="environment"/>, <paramref name="workerId"/>) ve
    /// açık anahtarı <paramref name="key"/>'inki. Geçerliyse sertifikayı döndürür.
    /// </summary>
    internal static X509Certificate2? ValidateIssued(
        string certificatePem, X509Certificate2 ca, string environment, string workerId, ECDsa key, DateTimeOffset now)
    {
        var certificate = Pem.TryLoadSingleCertificate(certificatePem, out var loaded) ? loaded : null;
        if (certificate is not null
            && PinnedChain.Verify(certificate, [ca], presented: null, now, CertificateUsages.ClientAuthOid)
            && WorkloadIdentity.TryGetWorkerIdentity(certificate, out var issuedEnvironment, out var issuedWorkerId)
            && string.Equals(issuedEnvironment, environment, StringComparison.Ordinal)
            && string.Equals(issuedWorkerId, workerId, StringComparison.Ordinal)
            && certificate.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(key.ExportSubjectPublicKeyInfo()))
        {
            return certificate;
        }

        certificate?.Dispose();
        return null;
    }

    /// <summary>Sertifikanın bitiş anı (UTC).</summary>
    internal static DateTimeOffset NotAfter(X509Certificate2 certificate) =>
        new(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero);

    private static EnrollmentAttempt Failed(string code, bool retry) => new(null, new ChannelFailure(code, retry));
}

/// <summary>Kayıt denemesinin sonucu: başarıda <see cref="Identity"/>, aksi <see cref="Failure"/>.</summary>
internal readonly record struct EnrollmentAttempt(AgentIdentity? Identity, ChannelFailure Failure);
