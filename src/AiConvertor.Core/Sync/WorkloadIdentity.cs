using System.Buffers;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AiConvertor.Core.Configuration;

namespace AiConvertor.Core.Sync;

/// <summary>
/// İş yükü kimliği (K-023): kimlik ölçütü sertifikanın URI SAN'ıdır; ad denetimi yapılmaz. Worker URI'si
/// <c>urn:aiconvertor:worker:&lt;ortam&gt;:&lt;id&gt;</c>, kontrol düzlemi URI'si <see cref="ControlPlaneUri"/>'dir.
/// </summary>
public static class WorkloadIdentity
{
    public const string ControlPlaneUri = "urn:aiconvertor:control-plane";

    private const string WorkerUriPrefix = "urn:aiconvertor:worker:";
    private const int WorkerIdChars = 32;
    private const string SubjectAltNameOid = "2.5.29.17";

    private static readonly SearchValues<char> LowerHex = SearchValues.Create("0123456789abcdef");
    private static readonly Asn1Tag UriTag = new(TagClass.ContextSpecific, 6);

    /// <summary>Worker URI'sini üretir.</summary>
    /// <exception cref="ArgumentException">Ortam adı kimlik kuralına ya da id 32 küçük harf hex'e uymuyor.</exception>
    public static string WorkerUri(string environment, string workerId)
    {
        if (!ConfigNames.IsIdentifier(environment))
        {
            throw new ArgumentException("The environment name is not a valid identifier.", nameof(environment));
        }

        if (!IsWorkerId(workerId))
        {
            throw new ArgumentException("The worker id must be 32 lowercase hexadecimal characters.", nameof(workerId));
        }

        return string.Concat(WorkerUriPrefix, environment, ":", workerId);
    }

    /// <summary>Yeni Worker kimliği: 16 rastgele bayt, küçük harf hex.</summary>
    public static string NewWorkerId() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(WorkerIdChars / 2));

    /// <summary>Worker URI'sini ayrıştırır; başarısızlıkta çıktılar boş dizedir.</summary>
    public static bool TryParseWorkerUri(string? uri, out string environment, out string workerId)
    {
        environment = workerId = "";
        if (uri is null || !uri.StartsWith(WorkerUriPrefix, StringComparison.Ordinal))
        {
            return false;
        }

        // Ortam adında ':' olamaz; fazladan ':' id'ye düşer ve hex denetiminde reddedilir.
        var rest = uri.AsSpan(WorkerUriPrefix.Length);
        var separator = rest.IndexOf(':');
        if (separator < 0)
        {
            return false;
        }

        var env = rest[..separator].ToString();
        var id = rest[(separator + 1)..].ToString();
        if (!ConfigNames.IsIdentifier(env) || !IsWorkerId(id))
        {
            return false;
        }

        (environment, workerId) = (env, id);
        return true;
    }

    /// <summary>
    /// SAN uzantısındaki URI'leri sırayla döndürür. Uzantı yoksa, birden çoksa ya da DER kodlaması bozuksa boş liste
    /// döner.
    /// </summary>
    public static IReadOnlyList<string> GetUris(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        X509Extension? san = null;
        foreach (var extension in certificate.Extensions)
        {
            if (string.Equals(extension.Oid?.Value, SubjectAltNameOid, StringComparison.Ordinal))
            {
                if (san is not null)
                {
                    return [];
                }

                san = extension;
            }
        }

        if (san is null)
        {
            return [];
        }

        try
        {
            var reader = new AsnReader(san.RawData, AsnEncodingRules.DER);
            var names = reader.ReadSequence();
            reader.ThrowIfNotEmpty();
            var uris = new List<string>();
            while (names.HasData)
            {
                // Oluşturulmuş (constructed) [6] DER'de geçersizdir; atlanmaz, okuma istisnasıyla bütün liste reddedilir.
                if (names.PeekTag().HasSameClassAndValue(UriTag))
                {
                    uris.Add(names.ReadCharacterString(UniversalTagNumber.IA5String, UriTag));
                }
                else
                {
                    names.ReadEncodedValue();
                }
            }

            return uris.AsReadOnly();
        }
        catch (AsnContentException)
        {
            return [];
        }
    }

    /// <summary>
    /// Sertifikadan Worker kimliğini okur. SAN'da Worker önekli tam olarak bir URI olmalı ve geçerli olmalıdır; sıfır ya
    /// da birden çoksa false döner.
    /// </summary>
    public static bool TryGetWorkerIdentity(X509Certificate2 certificate, out string environment, out string workerId)
    {
        environment = workerId = "";
        string? candidate = null;
        foreach (var uri in GetUris(certificate))
        {
            if (uri.StartsWith(WorkerUriPrefix, StringComparison.Ordinal))
            {
                if (candidate is not null)
                {
                    return false;
                }

                candidate = uri;
            }
        }

        return TryParseWorkerUri(candidate, out environment, out workerId);
    }

    private static bool IsWorkerId(string? value) =>
        value is { Length: WorkerIdChars } && !value.AsSpan().ContainsAnyExcept(LowerHex);
}
