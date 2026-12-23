using ConnectSecureMcp.Modules.Common.Models;

namespace ConnectSecureMcp.Modules.Mcp;

internal static class DesktopSetupEvaluator {
    internal sealed record SetupCheck(string Id, bool Ok, string Detail);

    internal sealed record SetupStatus(
        string Mode,
        bool ReadyForTools,
        bool Authenticated,
        string LoginUrl,
        string? NextStep,
        IReadOnlyList<SetupCheck> Checks,
        string DesktopSetupHint);

    internal static SetupStatus Evaluate(AppConfig config, bool authenticated) {
        var loginUrl = ConnectSecureMcpConstants.GetLoginUrl(config);
        var checks = new List<SetupCheck> {
            new("cs_url", !string.IsNullOrWhiteSpace(config.ConnectSecure.Url),
                string.IsNullOrWhiteSpace(config.ConnectSecure.Url) ? "CS_URL is not set" : config.ConnectSecure.Url),
            new("cs_tenant", !string.IsNullOrWhiteSpace(config.ConnectSecure.Tenant),
                string.IsNullOrWhiteSpace(config.ConnectSecure.Tenant) ? "CS_TENANT is not set" : config.ConnectSecure.Tenant),
            new("token_store", Directory.Exists(Path.GetDirectoryName(Path.GetFullPath(config.ConnectSecure.TokenStorePath)) ?? "./data"),
                $"sessions stored at {config.ConnectSecure.TokenStorePath}"),
            new("oauth_listener", !AppConfigRuntime.PortFallbackActive,
                AppConfigRuntime.PortFallbackActive
                    ? $"Port {config.HttpPort} was busy — using {AppConfigRuntime.EffectivePublicBaseUrl}. Set AUTH_BASE_URL to match or free the port and restart."
                    : $"OAuth server on {AppConfigRuntime.ResolveAuthBaseUrl(config)}"),
            new("session", authenticated || config.ConnectSecure.UsesApiKey,
                authenticated ? "active ConnectSecure session found"
                : config.ConnectSecure.UsesApiKey ? "no session — using CS_API_KEY"
                : "no session — browser login required")
        };

        string? nextStep = authenticated || config.ConnectSecure.UsesApiKey
            ? null
            : $"Ask the user to open {loginUrl} in a browser, sign in to ConnectSecure, then retry.";

        var desktopHint =
            "Desktop stdio: set CS_* settings with dotnet user-secrets (not the MCP host config env block when using WSL). "
            + "Restart the MCP host after changing them or the MCP binary.";

        return new SetupStatus(
            Mode: "desktop_stdio",
            ReadyForTools: checks.Where(c => c.Id is "cs_url" or "cs_tenant").All(c => c.Ok),
            Authenticated: authenticated || config.ConnectSecure.UsesApiKey,
            LoginUrl: loginUrl,
            NextStep: nextStep,
            Checks: checks,
            DesktopSetupHint: desktopHint);
    }
}
