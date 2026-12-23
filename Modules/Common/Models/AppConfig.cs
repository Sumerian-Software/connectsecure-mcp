using System.Globalization;
using ConnectSecureMcp.Modules.Common.Security;

namespace ConnectSecureMcp.Modules.Common.Models;

/// <summary>
/// Application configuration loaded from environment variables and user secrets
/// </summary>
internal sealed class AppConfig {
    public ConnectSecureSettings ConnectSecure { get; set; } = new();
    public required string AuthBaseUrl { get; init; }
    /// <summary>
    /// Public base URL used for login links and other user-facing URLs.
    /// Defaults to AuthBaseUrl. Set CS_PUBLIC_URL (or PUBLIC_BASE_URL) to
    /// override when the externally reachable URL differs from the OAuth redirect base.
    /// </summary>
    public string PublicBaseUrl { get; init; } = "";
    public int HttpPort { get; init; }

    public static AppConfig LoadFromEnvironment() {
        var config = new ConfigurationBuilder().AddUserSecretsAndEnvironment().Build();
        return LoadFromConfiguration(config);
    }

    public static AppConfig LoadFromConfiguration(IConfiguration config) {
        ArgumentNullException.ThrowIfNull(config);

        var connectSecureUrl = (config["CS_URL"]
            ?? throw new InvalidOperationException("CS_URL is required (your ConnectSecure pod's URL, e.g. https://pod101.myconnectsecure.com); set it with dotnet user-secrets or in the environment"))
            .TrimEnd('/');
        if (!Uri.TryCreate(connectSecureUrl, UriKind.Absolute, out var apiUri) || (apiUri.Scheme != "https" && apiUri.Scheme != "http")) {
            throw new InvalidOperationException("CS_URL must be an absolute http(s) URL");
        }
        var tenant = config["CS_TENANT"]?.Trim() is { Length: > 0 } name
            ? name
            : throw new InvalidOperationException("CS_TENANT is required (the company name you type on the ConnectSecure portal's sign-in page); set it with dotnet user-secrets or in the environment");
        var tokenStoreBackend = config["CS_TOKEN_STORE_BACKEND"] ?? "file";
        var tokenStorePath = config["CS_TOKEN_STORE"] ?? "./data/tokens.json";
        var redisConnection = SecretEnv.Get("CS_REDIS_CONNECTION");
        var authBaseUrl = config["AUTH_BASE_URL"] ?? "";
        var publicBaseUrl = config["CS_PUBLIC_URL"]
            ?? config["PUBLIC_BASE_URL"]
            ?? authBaseUrl;
        var httpPort = int.Parse(config["HTTP_PORT"] ?? "3000", CultureInfo.InvariantCulture);

        if (string.IsNullOrEmpty(authBaseUrl)) {
            authBaseUrl = $"http://localhost:{httpPort}";
        }
        if (string.IsNullOrEmpty(publicBaseUrl)) {
            publicBaseUrl = authBaseUrl;
        }

        return new AppConfig {
            ConnectSecure = new ConnectSecureSettings {
                Url = connectSecureUrl,
                Tenant = tenant,
                AuthUrlOverride = OptionalUrl(config, "CS_AUTH_URL"),
                PortalUrl = OptionalUrl(config, "CS_PORTAL_URL") ?? ConnectSecureSettings.DefaultPortalUrl,
                ConfigUrl = OptionalUrl(config, "CS_CONFIG_URL") ?? ConnectSecureSettings.DefaultConfigUrl,
                ApiKey = SecretEnv.Get("CS_API_KEY"),
                TokenStoreBackend = tokenStoreBackend,
                TokenStorePath = tokenStorePath,
                RedisConnection = redisConnection
            },
            AuthBaseUrl = authBaseUrl,
            PublicBaseUrl = publicBaseUrl,
            HttpPort = httpPort
        };
    }

    private static string? OptionalUrl(IConfiguration config, string name) {
        if (config[name]?.Trim().TrimEnd('/') is not { Length: > 0 } raw) {
            return null;
        }
        return Uri.TryCreate(raw, UriKind.Absolute, out var uri) && uri.Scheme is ("https" or "http")
            ? raw
            : throw new InvalidOperationException($"{name} must be an absolute http(s) URL");
    }
}
