using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using AiConvertor.ControlPlane.Audit;
using AiConvertor.ControlPlane.Documents;
using AiConvertor.ControlPlane.Hosting;
using AiConvertor.Core.Security;
using AiConvertor.Core.Sync;
using AiConvertor.Storage;
using Microsoft.Extensions.Logging;

namespace AiConvertor.ControlPlane.Security;

/// <summary>
/// Kontrol düzleminin iç CA'sı (K-023, docs/anahtar-yonetimi.md "İç CA"). İlk başlatmada ECDSA P-256 bir CA üretilir;
/// özel anahtarı zarf şifreli olarak <c>system/internal-ca</c> belgesinde saklanır ve sonraki başlatmalarda aynı CA
/// yüklenir. CA, Worker'lara ve iç dinleyiciye iş yükü sertifikası verir; kimlik yalnız URI SAN'dadır.
/// </summary>
/// <remarks>
/// <see cref="InitializeAsync"/>'ten önce her üye <see cref="InvalidOperationException"/> verir. Sertifika üretimi iş
/// parçacığı güvenlidir: imza bir kilit altında atılır (kayıt, yenileme ve sunucu sertifikası döndürme seyrektir).
/// </remarks>
internal sealed partial class InternalCa(
    SecretProtector protector,
    IConfigStore store,
    TimeProvider time,
    ILogger<InternalCa> logger) : IDisposable
{
    internal const string CreateAction = "system.internal_ca.create";
    internal const string AuditTarget = DocumentKinds.System + "/" + DocumentKinds.InternalCaId;
    internal const string LoadFailedMessage = "The internal CA could not be loaded.";

    internal const string CaSubject = "AiConvertor Internal CA";
    internal const string ServerSubject = "aiconvertor-control-plane";

    // EKU OID'lerinin tek kaynağı Core'dadır (5bM-11); buradaki adlar yalnız iç CA'nın çağıranları içindir.
    internal const string ClientAuthOid = CertificateUsages.ClientAuthOid;
    internal const string ServerAuthOid = CertificateUsages.ServerAuthOid;
    internal const int CaLifetimeYears = 10;
    internal const int SerialBytes = 16;

    /// <summary>Saat kaymasına pay: sertifikalar üretim anından bu kadar önce geçerli olur.</summary>
    internal static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(5);

    /// <summary>İç dinleyicinin sunucu sertifikasının ömrü.</summary>
    internal static readonly TimeSpan ServerCertificateLifetime = TimeSpan.FromHours(24);

    private const string EcPublicKeyOid = "1.2.840.10045.2.1";

    // SubjectPublicKeyInfo algoritma parametresi: namedCurve secp256r1 (1.2.840.10045.3.1.7) OID'inin DER yazımı.
    private static readonly byte[] P256Parameters = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

    private CaState? _state;

    /// <summary>CA sertifikasının açık kısmı (özel anahtarsız). Örnek paylaşılır; çağıran dispose etmez.</summary>
    public X509Certificate2 Certificate => State.Certificate;

    /// <summary>CA sertifikası: tek bir <c>CERTIFICATE</c> PEM bloğu.</summary>
    public string CertificatePem => State.Pem;

    /// <summary>CA sertifikası DER'inin SHA-256 özeti (kayıt token'ındaki pin). Her çağrı yeni bir kopya döndürür.</summary>
    public byte[] CertificateSha256 => State.Sha256.ToArray();

    private CaState State => Volatile.Read(ref _state)
        ?? throw new InvalidOperationException("The internal CA is not initialized; the control plane has not started.");

    /// <summary>
    /// CA belgesini okuma işleminde okur ve yükler; belge yoksa CA'yı üretir, belgeyi ve
    /// <c>system.internal_ca.create</c> audit satırını aynı yazma işleminde ekler. Belge çözülemez ya da ayrıştırılamazsa
    /// <see cref="ControlPlaneConfigurationException"/> (<see cref="LoadFailedMessage"/>) fırlatır.
    /// </summary>
    public async Task InitializeAsync(CancellationToken ct)
    {
        if (Volatile.Read(ref _state) is not null)
        {
            throw new InvalidOperationException("The internal CA is already initialized.");
        }

        StoredDocument? document;
        await using (var read = await store.BeginAsync(StoreAccess.Read, ct))
        {
            document = await read.GetDocumentAsync(DocumentKinds.System, "", DocumentKinds.InternalCaId, ct);
        }

        var state = document is null ? await CreateAsync(ct) : Load(document);
        if (Interlocked.CompareExchange(ref _state, state, null) is not null)
        {
            state.Dispose();
            throw new InvalidOperationException("The internal CA is already initialized.");
        }
    }

    /// <summary>
    /// CSR'si doğrulanmış Worker'a iş yükü sertifikası verir: konu <c>CN=&lt;workerId&gt;</c>, SAN'da yalnız Worker URI'si,
    /// EKU yalnız clientAuth; ömür <see cref="SyncProtocol.WorkerCertificateLifetime"/> (CA'nın ömrüyle sınırlı).
    /// CSR'deki uzantılar ve öznitelikler kopyalanmaz.
    /// </summary>
    /// <exception cref="InternalCaException">
    /// <see cref="InternalCaException.CsrInvalid"/>: CSR <see cref="SyncProtocol.MaxCsrPemBytes"/>'ı aşıyor, imzası
    /// doğrulanamıyor ya da açık anahtarı ECDSA P-256 değil.
    /// </exception>
    /// <exception cref="ArgumentException">Ortam adı ya da Worker kimliği geçersiz.</exception>
    public IssuedCertificate IssueWorkerCertificate(string environment, string workerId, string csrPem)
    {
        ArgumentNullException.ThrowIfNull(csrPem);
        var uri = WorkloadIdentity.WorkerUri(environment, workerId);
        var ca = State;

        var request = new CertificateRequest(CommonName(workerId), ReadCsrPublicKey(csrPem), HashAlgorithmName.SHA256);
        AddLeafExtensions(request, ClientAuthOid, uri, ca);
        var (notBefore, notAfter) = Validity(ca, SyncProtocol.WorkerCertificateLifetime);
        var certificate = Sign(ca, request, notBefore, notAfter);
        return new IssuedCertificate(certificate, certificate.SerialNumber, notAfter);
    }

    /// <summary>
    /// İç dinleyici için bellekte geçici P-256 anahtarlı sunucu sertifikası üretir: konu
    /// <c>CN=aiconvertor-control-plane</c>, SAN'da yalnız <see cref="WorkloadIdentity.ControlPlaneUri"/>, EKU yalnız
    /// serverAuth; ömür 24 saat (CA'nın ömrüyle sınırlı). Sertifika özel anahtarlıdır; TLS'e verilmeden önce
    /// <see cref="TlsCertificates.PrepareForTls"/>'ten geçirilir. Dispose çağıranın işidir.
    /// </summary>
    public X509Certificate2 IssueServerCertificate()
    {
        var ca = State;
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(CommonName(ServerSubject), key, HashAlgorithmName.SHA256);
        AddLeafExtensions(request, ServerAuthOid, WorkloadIdentity.ControlPlaneUri, ca);
        var (notBefore, notAfter) = Validity(ca, ServerCertificateLifetime);
        using var certificate = Sign(ca, request, notBefore, notAfter);
        return certificate.CopyWithPrivateKey(key);
    }

    public void Dispose() => Interlocked.Exchange(ref _state, null)?.Dispose();

    /// <summary>16 rastgele bayt; en yüksek bit 0 (pozitif tam sayı), ilk bayt sıfır değil (DER'de tam 16 bayt).</summary>
    internal static byte[] NewSerial()
    {
        var serial = new byte[SerialBytes];
        do
        {
            RandomNumberGenerator.Fill(serial);
            serial[0] &= 0x7F;
        }
        while (serial[0] == 0);

        return serial;
    }

    /// <summary>Açık anahtar ECDSA P-256 (id-ecPublicKey, namedCurve secp256r1) ise true.</summary>
    internal static bool IsP256(PublicKey key) =>
        string.Equals(key.Oid.Value, EcPublicKeyOid, StringComparison.Ordinal)
        && key.EncodedParameters is { } parameters
        && parameters.RawData.AsSpan().SequenceEqual(P256Parameters);

    private async Task<CaState> CreateAsync(CancellationToken ct)
    {
        var (state, json) = Generate(WholeSeconds(time.GetUtcNow()));
        try
        {
            await using var transaction = await store.BeginAsync(StoreAccess.Write, ct);
            if (!await transaction.TryInsertDocumentAsync(new DocumentWrite(
                    DocumentKinds.System, "", DocumentKinds.InternalCaId, DocumentKinds.CurrentVersion, json), ct))
            {
                // Aynı veri dizinini kullanan başka bir süreç CA'yı okuma ile yazma arasında ekledi; onunki kullanılır.
                var existing = await transaction.GetDocumentAsync(
                    DocumentKinds.System, "", DocumentKinds.InternalCaId, ct)
                    ?? throw new ControlPlaneConfigurationException(LoadFailedMessage);
                state.Dispose();
                return Load(existing);
            }

            var sha256 = Convert.ToHexStringLower(state.Sha256);
            await AuditLog.AppendAsync(transaction, null, CreateAction, AuditTarget,
                new Dictionary<string, object?> { ["sha256"] = sha256 }, ct);
            await transaction.CommitAsync(ct);
            LogCreated(logger, sha256);
            return state;
        }
        catch
        {
            // Dispose tekrarında etkisizdir; eşzamanlı ekleme dalında yükleme hatası da buraya düşer.
            state.Dispose();
            throw;
        }
    }

    private (CaState State, string Json) Generate(DateTimeOffset now)
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        X509Certificate2? certificate = null;
        byte[]? pkcs8 = null;
        try
        {
            var subject = CommonName(CaSubject);
            var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
            request.CertificateExtensions.Add(
                new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            certificate = request.Create(subject, X509SignatureGenerator.CreateForECDsa(key), now - ClockSkew,
                now.AddYears(CaLifetimeYears), NewSerial());

            pkcs8 = key.ExportPkcs8PrivateKey();
            var document = new InternalCaDocument
            {
                CertificatePem = certificate.ExportCertificatePem(),
                PrivateKey = protector.Protect(Convert.ToBase64String(pkcs8), InternalCaDocument.AssociatedData),
            };
            return (new CaState(certificate, key), document.ToJson());
        }
        catch
        {
            certificate?.Dispose();
            key.Dispose();
            throw;
        }
        finally
        {
            if (pkcs8 is not null)
            {
                CryptographicOperations.ZeroMemory(pkcs8);
            }
        }
    }

    private CaState Load(StoredDocument document)
    {
        if (document.SchemaVersion != DocumentKinds.CurrentVersion)
        {
            throw new ControlPlaneConfigurationException(LoadFailedMessage);
        }

        X509Certificate2? certificate = null;
        ECDsa? key = null;
        byte[]? pkcs8 = null;
        try
        {
            var content = JsonSerializer.Deserialize(document.Json, ControlPlaneJsonContext.Default.InternalCaDocument)
                ?? throw new JsonException("The internal CA document is null.");
            certificate = X509Certificate2.CreateFromPem(content.CertificatePem);
            pkcs8 = Convert.FromBase64String(protector.Unprotect(content.PrivateKey, InternalCaDocument.AssociatedData));
            key = ECDsa.Create();
            key.ImportPkcs8PrivateKey(pkcs8, out var read);

            // Anahtar sertifikanın anahtarı olmalı: aksi halde verilen sertifikalar CA'ya zincirlenmezdi.
            if (read != pkcs8.Length
                || !IsP256(certificate.PublicKey)
                || !certificate.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(key.ExportSubjectPublicKeyInfo()))
            {
                throw new CryptographicException("The internal CA key does not match its certificate.");
            }

            return new CaState(certificate, key);
        }
        catch (Exception ex) when (
            ex is JsonException or EnvelopeDecryptionException or FormatException or CryptographicException)
        {
            // Mesaj belge içeriğini taşımaz; iç istisnalar da değer yazmaz.
            certificate?.Dispose();
            key?.Dispose();
            throw new ControlPlaneConfigurationException(LoadFailedMessage, ex);
        }
        finally
        {
            if (pkcs8 is not null)
            {
                CryptographicOperations.ZeroMemory(pkcs8);
            }
        }
    }

    private static PublicKey ReadCsrPublicKey(string csrPem)
    {
        // Her karakter en az bir UTF-8 baytıdır: uzun girdide bayt sayımı yapılmaz.
        if (csrPem.Length > SyncProtocol.MaxCsrPemBytes || Encoding.UTF8.GetByteCount(csrPem) > SyncProtocol.MaxCsrPemBytes)
        {
            throw CsrInvalid();
        }

        CertificateRequest request;
        try
        {
            request = CertificateRequest.LoadSigningRequestPem(
                csrPem, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.Default);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or FormatException)
        {
            throw CsrInvalid();
        }

        return IsP256(request.PublicKey) ? request.PublicKey : throw CsrInvalid();
    }

    private static InternalCaException CsrInvalid() =>
        new(InternalCaException.CsrInvalid, InternalCaException.CsrInvalidMessage);

    private static void AddLeafExtensions(CertificateRequest request, string usageOid, string uri, CaState ca)
    {
        var extensions = request.CertificateExtensions;
        extensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        extensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        extensions.Add(new X509EnhancedKeyUsageExtension([new Oid(usageOid)], false));
        var san = new SubjectAlternativeNameBuilder();
        san.AddUri(new Uri(uri, UriKind.Absolute));
        extensions.Add(san.Build());
        extensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(ca.KeyIdentifier));
    }

    private (DateTimeOffset NotBefore, DateTimeOffset NotAfter) Validity(CaState ca, TimeSpan lifetime)
    {
        // Sertifika zamanları saniye hassasiyetindedir; kesilmiş an, dönen NotAfter'ı sertifikadakiyle eşit tutar.
        var now = WholeSeconds(time.GetUtcNow());
        var notAfter = now + lifetime;
        if (notAfter > ca.NotAfter)
        {
            notAfter = ca.NotAfter;
        }

        var notBefore = now - ClockSkew;
        if (notAfter <= notBefore)
        {
            throw new InvalidOperationException("The internal CA has expired.");
        }

        return (notBefore, notAfter);
    }

    private static X509Certificate2 Sign(
        CaState ca, CertificateRequest request, DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        var serial = NewSerial();
        lock (ca.SignLock)
        {
            return request.Create(ca.Issuer, ca.Generator, notBefore, notAfter, serial);
        }
    }

    private static X500DistinguishedName CommonName(string value)
    {
        var builder = new X500DistinguishedNameBuilder();
        builder.AddCommonName(value);
        return builder.Build();
    }

    private static DateTimeOffset WholeSeconds(DateTimeOffset value) =>
        new(value.UtcTicks - (value.UtcTicks % TimeSpan.TicksPerSecond), TimeSpan.Zero);

    [LoggerMessage(Level = LogLevel.Information,
        Message = "Created the internal certificate authority; certificate SHA-256 {Sha256}.")]
    private static partial void LogCreated(ILogger logger, string sha256);

    /// <summary>Yüklenmiş CA: sertifika, imza anahtarı ve türetilmiş değerler.</summary>
    private sealed class CaState : IDisposable
    {
        internal CaState(X509Certificate2 certificate, ECDsa key)
        {
            if (certificate.Extensions.OfType<X509SubjectKeyIdentifierExtension>().ToArray() is not [var identifier])
            {
                throw new CryptographicException("The internal CA certificate has no single subject key identifier.");
            }

            Certificate = certificate;
            Key = key;
            Issuer = certificate.SubjectName;
            KeyIdentifier = identifier.SubjectKeyIdentifierBytes.ToArray();
            Pem = certificate.ExportCertificatePem();
            Sha256 = SHA256.HashData(certificate.RawData);
            NotAfter = new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero);
            Generator = X509SignatureGenerator.CreateForECDsa(key);
        }

        public X509Certificate2 Certificate { get; }

        public ECDsa Key { get; }

        public X500DistinguishedName Issuer { get; }

        public byte[] KeyIdentifier { get; }

        public string Pem { get; }

        public byte[] Sha256 { get; }

        public DateTimeOffset NotAfter { get; }

        public X509SignatureGenerator Generator { get; }

        public Lock SignLock { get; } = new();

        public void Dispose()
        {
            Certificate.Dispose();
            Key.Dispose();
        }
    }
}

/// <summary>Verilen Worker sertifikası; <see cref="SerialHex"/> büyük harf hex'tir ve ordinal karşılaştırılır.</summary>
internal sealed record IssuedCertificate(X509Certificate2 Certificate, string SerialHex, DateTimeOffset NotAfter);
