using System.Net;
using System.Text.Json;
using AiConvertor.Core.Configuration;
using AiConvertor.Core.Errors;
using AiConvertor.Core.Net;
using AiConvertor.Policies.Configuration;
using AiConvertor.Spi.Policies;

namespace AiConvertor.Policies.Security;

/// <summary><c>ip-filter</c>: FR-4.7 ile çözülen istemci adresini CIDR izin ve engel listelerine göre değerlendirir.</summary>
internal sealed class IpFilterPolicyFactory : IPolicyFactory
{
    internal const int MaxEntries = 256;
    internal const string InvalidCidrMessage = "Value is not a valid CIDR network.";

    public string Type => "ip-filter";

    public PolicyCategory Category => PolicyCategory.Security;

    public PolicyBodyAccess BodyAccess => PolicyBodyAccess.None;

    public IReadOnlyList<ConfigError> Validate(JsonElement config, string configPath) =>
        Read(config, configPath, out _, out _).Errors;

    public IPolicy Create(JsonElement config, PolicyCreateContext context) =>
        Read(config, "$", out var allow, out var deny).HasErrors
            ? throw new InvalidOperationException("Policy config is invalid.")
            : new IpFilterPolicy(ToNetworks(allow), ToNetworks(deny));

    private static PolicyConfigReader Read(JsonElement config, string path, out string[] allow, out string[] deny)
    {
        var reader = new PolicyConfigReader();
        allow = deny = [];
        if (!reader.BeginObject(config, path, ["allow", "deny"]))
        {
            return reader;
        }

        allow = reader.ReadStringArray(config, path, "allow", MaxEntries, CheckCidr);
        deny = reader.ReadStringArray(config, path, "deny", MaxEntries, CheckCidr);
        if (!reader.HasErrors && allow.Length == 0 && deny.Length == 0)
        {
            reader.Add(path, ConfigErrorCodes.InvalidPolicyConfig,
                "At least one of allow or deny must contain a network.");
        }

        return reader;
    }

    private static ValueIssue? CheckCidr(string text) =>
        CidrParser.TryParse(text, out _) ? null : new ValueIssue(ConfigErrorCodes.InvalidCidr, InvalidCidrMessage);

    // Metinler Read'de doğrulandı; ayrıştırma hatası beklenmez, olursa kurulum fail-closed başarısız olur.
    private static IPNetwork[] ToNetworks(string[] texts) =>
        Array.ConvertAll(texts, text => CidrParser.TryParse(text, out var network)
            ? network
            : throw new InvalidOperationException("Policy config is invalid."));
}

/// <summary>Karar sırası: engel listesi, sonra dolu izin listesi. Ret başlıksız 403 <c>ERR-201</c>'dir.</summary>
internal sealed class IpFilterPolicy(IPNetwork[] allow, IPNetwork[] deny) : IPolicy
{
    private static readonly PolicyOutcome Denied = PolicyOutcome.Reject(GatewayErrors.ClientAddressDenied);

    // Bağlantı adresi (RemoteIpAddress) değil, FR-4.7'nin çözdüğü adres kullanılır: sahte XFF ya da Forwarded bunu
    // değiştiremez.
    public ValueTask<PolicyOutcome> OnRequestAsync(PolicyContext context, CancellationToken cancellationToken) =>
        new(IsAllowed(context.ClientIp) ? PolicyOutcome.Continue : Denied);

    private bool IsAllowed(IPAddress client)
    {
        // IPNetwork.Contains aile farkında false döner; IPv4-eşlenmiş istemci IPv4 kurallarıyla eşleşmelidir.
        if (client.IsIPv4MappedToIPv6)
        {
            client = client.MapToIPv4();
        }

        // Bilinmeyen istemci (T-M2-08) "::"dır ve "::/0" gibi bir ağa düşebilir; adres gibi değerlendirilmez. İzin
        // listesi varken fail-closed reddedilir; yalnız engel listesi varken engellenecek bir adresi yoktur.
        return client.Equals(IPAddress.IPv6None)
            ? allow.Length == 0
            : !AnyContains(deny, client) && (allow.Length == 0 || AnyContains(allow, client));
    }

    private static bool AnyContains(IPNetwork[] networks, IPAddress client)
    {
        foreach (var network in networks)
        {
            if (network.Contains(client))
            {
                return true;
            }
        }

        return false;
    }
}
