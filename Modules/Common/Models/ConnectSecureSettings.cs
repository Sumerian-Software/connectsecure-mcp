namespace ConnectSecureMcp.Modules.Common.Models;

internal sealed class ConnectSecureSettings {
    internal const string DefaultPortalUrl = "https://portal.myconnectsecure.com";
    internal const string DefaultConfigUrl = "https://configuration.myconnectsecure.com";

    private static readonly string[] EuPods = ["pod300", "pod301", "pod400", "pod401", "pod600"];
    private static readonly string[] RowPods = ["pod500"];

    /// <summary>The tenant's pod URL, e.g. https://pod101.myconnectsecure.com.</summary>
    public string Url { get; set; } = string.Empty;

    /// <summary>The company name typed on ConnectSecure's own sign-in page.</summary>
    public string Tenant { get; set; } = string.Empty;

    /// <summary>Overrides the identity provider chosen from the pod's region.</summary>
    public string? AuthUrlOverride { get; set; }

    /// <summary>Portal origin; its /overview page is the only redirect ConnectSecure registers for the tenant's client.</summary>
    public string PortalUrl { get; set; } = DefaultPortalUrl;

    /// <summary>Serves the lookup from company name to client id, tenant id and pod.</summary>
    public string ConfigUrl { get; set; } = DefaultConfigUrl;

    /// <summary>Optional API key (tenant+client_id:client_secret) used in stdio mode when no one has signed in.</summary>
    public string? ApiKey { get; set; }

    /// <summary>file (default) or redis.</summary>
    public string TokenStoreBackend { get; set; } = "file";
    public string TokenStorePath { get; set; } = string.Empty;
    /// <summary>StackExchange.Redis connection string when <see cref="TokenStoreBackend"/> is redis.</summary>
    public string? RedisConnection { get; set; }

    public bool UsesApiKey => !string.IsNullOrWhiteSpace(ApiKey);

    public string PodId => new Uri(Url).Host.Split('.')[0].ToLowerInvariant();

    public string AuthUrl => AuthUrlOverride is { Length: > 0 } configured ? configured.TrimEnd('/') : DefaultAuthUrl(PodId);

    public string RedirectUri => PortalUrl.TrimEnd('/') + "/overview";

    // The portal picks the identity provider the same way, from pod lists in its own bundle.
    internal static string DefaultAuthUrl(string podId) =>
        EuPods.Contains(podId, StringComparer.OrdinalIgnoreCase) ? "https://authprodeu.myconnectsecure.com"
        : RowPods.Contains(podId, StringComparer.OrdinalIgnoreCase) ? "https://authprodrow.myconnectsecure.com"
        : "https://authprod.myconnectsecure.com";
}
